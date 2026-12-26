mod common;

use std::collections::BTreeSet;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePublicKey as _;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use futures_util::stream::{self, BoxStream};
use grit::enroute::{
    BackendError, CommitIdentity, EnrouteBackend, ExpectedOld, FileChange, FileMode, GitBackend,
    RefUpdate as BackendRefUpdate,
};
use grit::hook_sig::{self, Covered, HookSigError, HookVerifyingKey};
use grit::model::{Action, VisibilityPreset};
use grit::proto::enroute::api::v1alpha1 as api;
use grit::proto::enroute::common::v1alpha1::{ObjectId, RepoKey};
use grit::proto::enroute::hook::v1alpha1 as hook;
use prost::Message as _;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint, Server};
use tower::{Layer, ServiceExt as _};

// ── independent protobuf wire helpers ─────────────────────────────────────

fn read_varint(bytes: &[u8], cursor: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = bytes[*cursor];
        *cursor += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
        assert!(shift < 64, "varint is too long");
    }
}

fn wire_tags(bytes: &[u8]) -> Vec<u32> {
    let mut cursor = 0usize;
    let mut tags = Vec::new();
    while cursor < bytes.len() {
        let key = read_varint(bytes, &mut cursor);
        let field = u32::try_from(key >> 3).expect("field number fits u32");
        tags.push(field);
        match key & 7 {
            0 => {
                read_varint(bytes, &mut cursor);
            }
            1 => cursor += 8,
            2 => {
                let len = usize::try_from(read_varint(bytes, &mut cursor)).expect("len fits");
                cursor += len;
            }
            5 => cursor += 4,
            wire => panic!("unexpected protobuf wire type {wire}"),
        }
        assert!(cursor <= bytes.len(), "protobuf field overran buffer");
    }
    tags.sort_unstable();
    tags.dedup();
    tags
}

fn assert_tags<M: prost::Message>(label: &str, message: &M, expected: &[u32]) {
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(
        wire_tags(&message.encode_to_vec()),
        expected,
        "wire field numbers for {label}"
    );
}

fn pb_varint(value: u64, out: &mut Vec<u8>) {
    let mut value = value;
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return;
        }
    }
}

fn pb_field_varint(field: u32, value: u64, out: &mut Vec<u8>) {
    pb_varint(u64::from(field) << 3, out);
    pb_varint(value, out);
}

fn pb_field_bytes(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
    pb_varint((u64::from(field) << 3) | 2, out);
    pb_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn pb_field_str(field: u32, value: &str, out: &mut Vec<u8>) {
    pb_field_bytes(field, value.as_bytes(), out);
}

macro_rules! assert_enum_values {
    ($ty:ty, [$(($variant:ident, $value:expr, $name:literal)),+ $(,)?]) => {
        $(
            assert_eq!(
                <$ty>::$variant as i32,
                $value,
                concat!(stringify!($ty), "::", stringify!($variant), " numeric value")
            );
            assert_eq!(
                <$ty>::$variant.as_str_name(),
                $name,
                concat!(stringify!($ty), "::", stringify!($variant), " proto name")
            );
            assert_eq!(
                <$ty>::from_str_name($name),
                Some(<$ty>::$variant),
                concat!("from_str_name(", $name, ")")
            );
        )+
    };
}

// ── protobuf contract shape and golden wire numbers ───────────────────────

#[test]
fn common_and_hook_wire_contract_matches_enroute_v0_4_2() {
    assert_tags(
        "RepoKey",
        &RepoKey {
            key: "acme/widgets".to_string(),
        },
        &[1],
    );
    assert_tags(
        "ObjectId",
        &ObjectId {
            hex: "a".repeat(40),
        },
        &[1],
    );

    assert_enum_values!(
        hook::Access,
        [
            (Unspecified, 0, "ACCESS_UNSPECIFIED"),
            (Read, 1, "ACCESS_READ"),
            (Write, 2, "ACCESS_WRITE"),
        ]
    );
    assert_enum_values!(
        hook::Denial,
        [
            (Unspecified, 0, "DENIAL_UNSPECIFIED"),
            (Unauthorized, 1, "DENIAL_UNAUTHORIZED"),
            (Forbidden, 2, "DENIAL_FORBIDDEN"),
            (NotFound, 3, "DENIAL_NOT_FOUND"),
        ]
    );
    assert_enum_values!(
        hook::Judgement,
        [
            (Unspecified, 0, "JUDGEMENT_UNSPECIFIED"),
            (Allow, 1, "JUDGEMENT_ALLOW"),
            (Refuse, 2, "JUDGEMENT_REFUSE"),
        ]
    );

    let header = hook::Header {
        name: "authorization".to_string(),
        value: "Bearer token".to_string(),
    };
    assert_tags("hook.Header", &header, &[1, 2]);

    let authorize = hook::AuthorizeRequest {
        repo_path: "acme/widgets.git".to_string(),
        headers: vec![header.clone()],
        access: hook::Access::Write as i32,
    };
    assert_tags("hook.AuthorizeRequest", &authorize, &[1, 2, 3]);

    let granted = hook::Granted {
        repo: Some(RepoKey {
            key: "repo-acme-widgets".to_string(),
        }),
        actor: "user-1".to_string(),
        context: b"opaque".to_vec(),
    };
    assert_tags("hook.Granted", &granted, &[1, 2, 3]);

    let challenge = hook::Challenge {
        www_authenticate: "Basic realm=\"grit\"".to_string(),
        help: "Sign in\n".to_string(),
    };
    assert_tags("hook.Challenge", &challenge, &[1, 2]);

    let denied = hook::Denied {
        denial: hook::Denial::Unauthorized as i32,
        challenge: Some(challenge.clone()),
    };
    assert_tags("hook.Denied", &denied, &[1, 2]);

    let authorize_granted = hook::AuthorizeResponse {
        outcome: Some(hook::authorize_response::Outcome::Granted(granted.clone())),
    };
    assert_tags("hook.AuthorizeResponse.granted", &authorize_granted, &[1]);
    let authorize_denied = hook::AuthorizeResponse {
        outcome: Some(hook::authorize_response::Outcome::Denied(denied.clone())),
    };
    assert_tags("hook.AuthorizeResponse.denied", &authorize_denied, &[2]);

    let ref_command = hook::RefCommand {
        refname: "refs/heads/main".to_string(),
        old_object_id: Some(ObjectId {
            hex: "a".repeat(40),
        }),
        new_object_id: Some(ObjectId {
            hex: "b".repeat(40),
        }),
        force: true,
    };
    assert_tags("hook.RefCommand", &ref_command, &[1, 2, 3, 4]);

    let pre_receive = hook::PreReceiveRequest {
        repo: Some(RepoKey {
            key: "repo-acme-widgets".to_string(),
        }),
        actor: "user-1".to_string(),
        commands: vec![ref_command.clone()],
        context: b"opaque".to_vec(),
        push_options: vec!["ci.skip".to_string()],
    };
    assert_tags("hook.PreReceiveRequest", &pre_receive, &[1, 2, 3, 4, 5]);

    let judgement = hook::RefJudgement {
        refname: "refs/heads/main".to_string(),
        judgement: hook::Judgement::Refuse as i32,
        reason: "protected".to_string(),
    };
    assert_tags("hook.RefJudgement", &judgement, &[1, 2, 3]);

    let pre_receive_response = hook::PreReceiveResponse {
        judgements: vec![judgement],
    };
    assert_tags("hook.PreReceiveResponse", &pre_receive_response, &[1]);

    let post_receive = hook::PostReceiveRequest {
        repo: Some(RepoKey {
            key: "repo-acme-widgets".to_string(),
        }),
        actor: "user-1".to_string(),
        commands: vec![ref_command],
        context: b"opaque".to_vec(),
        push_options: vec!["ci.skip".to_string()],
    };
    assert_tags("hook.PostReceiveRequest", &post_receive, &[1, 2, 3, 4, 5]);

    let post_receive_response = hook::PostReceiveResponse {
        messages: vec!["remote line".to_string()],
    };
    assert_tags("hook.PostReceiveResponse", &post_receive_response, &[1]);

    let visible_refs = hook::VisibleRefsRequest {
        repo: Some(RepoKey {
            key: "repo-acme-widgets".to_string(),
        }),
        actor: "user-1".to_string(),
        access: hook::Access::Read as i32,
        refnames: vec!["refs/heads/main".to_string()],
        context: b"opaque".to_vec(),
    };
    assert_tags("hook.VisibleRefsRequest", &visible_refs, &[1, 2, 3, 4, 5]);

    let visible_refs_response = hook::VisibleRefsResponse {
        refnames: vec!["refs/heads/main".to_string()],
    };
    assert_tags("hook.VisibleRefsResponse", &visible_refs_response, &[1]);

    let request_authorize = hook::HookRequest {
        call: Some(hook::hook_request::Call::Authorize(authorize)),
    };
    assert_tags("hook.HookRequest.authorize", &request_authorize, &[1]);
    let request_pre_receive = hook::HookRequest {
        call: Some(hook::hook_request::Call::PreReceive(pre_receive)),
    };
    assert_tags("hook.HookRequest.pre_receive", &request_pre_receive, &[2]);
    let request_post_receive = hook::HookRequest {
        call: Some(hook::hook_request::Call::PostReceive(post_receive)),
    };
    assert_tags("hook.HookRequest.post_receive", &request_post_receive, &[3]);
    let request_visible_refs = hook::HookRequest {
        call: Some(hook::hook_request::Call::VisibleRefs(visible_refs)),
    };
    assert_tags("hook.HookRequest.visible_refs", &request_visible_refs, &[4]);

    let response_authorize = hook::HookResponse {
        answer: Some(hook::hook_response::Answer::Authorize(authorize_granted)),
    };
    assert_tags("hook.HookResponse.authorize", &response_authorize, &[1]);
    let response_pre_receive = hook::HookResponse {
        answer: Some(hook::hook_response::Answer::PreReceive(
            pre_receive_response,
        )),
    };
    assert_tags("hook.HookResponse.pre_receive", &response_pre_receive, &[2]);
    let response_post_receive = hook::HookResponse {
        answer: Some(hook::hook_response::Answer::PostReceive(
            post_receive_response,
        )),
    };
    assert_tags(
        "hook.HookResponse.post_receive",
        &response_post_receive,
        &[3],
    );
    let response_visible_refs = hook::HookResponse {
        answer: Some(hook::hook_response::Answer::VisibleRefs(
            visible_refs_response,
        )),
    };
    assert_tags(
        "hook.HookResponse.visible_refs",
        &response_visible_refs,
        &[4],
    );
}

#[test]
fn golden_hook_wire_fixtures_decode_to_the_expected_messages() -> Result<()> {
    let mut header = Vec::new();
    pb_field_str(1, "authorization", &mut header);
    pb_field_str(2, "Bearer abc", &mut header);
    let mut authorize = Vec::new();
    pb_field_str(1, "acme/widgets.git", &mut authorize);
    pb_field_bytes(2, &header, &mut authorize);
    pb_field_varint(3, hook::Access::Write as u64, &mut authorize);
    let mut hook_request = Vec::new();
    pb_field_bytes(1, &authorize, &mut hook_request);
    let decoded = hook::HookRequest::decode(hook_request.as_slice())?;
    assert_eq!(
        decoded,
        hook::HookRequest {
            call: Some(hook::hook_request::Call::Authorize(
                hook::AuthorizeRequest {
                    repo_path: "acme/widgets.git".to_string(),
                    headers: vec![hook::Header {
                        name: "authorization".to_string(),
                        value: "Bearer abc".to_string(),
                    }],
                    access: hook::Access::Write as i32,
                },
            )),
        }
    );

    let old = "a".repeat(40);
    let new = "b".repeat(40);
    let mut old_id = Vec::new();
    pb_field_str(1, &old, &mut old_id);
    let mut new_id = Vec::new();
    pb_field_str(1, &new, &mut new_id);
    let mut update_command = Vec::new();
    pb_field_str(1, "refs/heads/main", &mut update_command);
    pb_field_bytes(2, &old_id, &mut update_command);
    pb_field_bytes(3, &new_id, &mut update_command);
    pb_field_varint(4, 1, &mut update_command);
    assert_eq!(
        hook::RefCommand::decode(update_command.as_slice())?,
        hook::RefCommand {
            refname: "refs/heads/main".to_string(),
            old_object_id: Some(ObjectId { hex: old.clone() }),
            new_object_id: Some(ObjectId { hex: new.clone() }),
            force: true,
        }
    );

    let mut create_command = Vec::new();
    pb_field_str(1, "refs/heads/new", &mut create_command);
    pb_field_bytes(3, &new_id, &mut create_command);
    assert_eq!(
        hook::RefCommand::decode(create_command.as_slice())?,
        hook::RefCommand {
            refname: "refs/heads/new".to_string(),
            old_object_id: None,
            new_object_id: Some(ObjectId { hex: new }),
            force: false,
        }
    );

    let mut delete_command = Vec::new();
    pb_field_str(1, "refs/tags/v1", &mut delete_command);
    pb_field_bytes(2, &old_id, &mut delete_command);
    assert_eq!(
        hook::RefCommand::decode(delete_command.as_slice())?,
        hook::RefCommand {
            refname: "refs/tags/v1".to_string(),
            old_object_id: Some(ObjectId { hex: old }),
            new_object_id: None,
            force: false,
        }
    );

    let mut rejection = Vec::new();
    pb_field_varint(
        1,
        api::ref_update_outcome::rejection::Reason::DeleteCurrent as u64,
        &mut rejection,
    );
    let mut outcome = Vec::new();
    pb_field_str(1, "refs/heads/main", &mut outcome);
    pb_field_bytes(2, &rejection, &mut outcome);
    let mut response = Vec::new();
    pb_field_bytes(1, &outcome, &mut response);
    let decoded = api::UpdateRefsResponse::decode(response.as_slice())?;
    assert_eq!(decoded.outcomes.len(), 1);
    assert_eq!(decoded.outcomes[0].refname, "refs/heads/main");
    assert_eq!(
        decoded.outcomes[0].rejection.as_ref().map(|r| r.reason),
        Some(api::ref_update_outcome::rejection::Reason::DeleteCurrent as i32)
    );

    Ok(())
}

#[test]
fn repository_and_ref_wire_contract_matches_enroute_v0_4_2() {
    assert_enum_values!(
        api::ObjectFormat,
        [
            (Unspecified, 0, "OBJECT_FORMAT_UNSPECIFIED"),
            (Sha1, 1, "OBJECT_FORMAT_SHA1"),
            (Sha256, 2, "OBJECT_FORMAT_SHA256"),
        ]
    );
    assert_enum_values!(
        api::ref_update_outcome::rejection::Reason,
        [
            (Unspecified, 0, "REASON_UNSPECIFIED"),
            (MissingObjects, 1, "REASON_MISSING_OBJECTS"),
            (FunnyRefname, 2, "REASON_FUNNY_REFNAME"),
            (NonCommitObject, 3, "REASON_NON_COMMIT_OBJECT"),
            (Policy, 4, "REASON_POLICY"),
            (NonFastForward, 5, "REASON_NON_FAST_FORWARD"),
            (AlreadyExists, 6, "REASON_ALREADY_EXISTS"),
            (InvalidRefname, 7, "REASON_INVALID_REFNAME"),
            (AtomicFailure, 8, "REASON_ATOMIC_FAILURE"),
            (RepeatedRef, 9, "REASON_REPEATED_REF"),
            (DeleteCurrent, 10, "REASON_DELETE_CURRENT"),
        ]
    );

    let repo = api::Repository {
        repo: Some(RepoKey {
            key: "acme/widgets".to_string(),
        }),
        default_branch: "refs/heads/trunk".to_string(),
        last_push: Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
        object_format: api::ObjectFormat::Sha1 as i32,
    };
    assert_tags("api.Repository", &repo, &[1, 2, 3, 4]);

    let create_repository = api::CreateRepositoryRequest {
        default_branch: "refs/heads/main".to_string(),
        repo: Some(RepoKey {
            key: "acme/widgets".to_string(),
        }),
        object_format: api::ObjectFormat::Sha1 as i32,
    };
    assert_tags(
        "api.CreateRepositoryRequest",
        &create_repository,
        &[1, 2, 3],
    );
    assert_tags(
        "api.CreateRepositoryResponse",
        &api::CreateRepositoryResponse {
            repository: Some(repo.clone()),
        },
        &[1],
    );
    assert_tags(
        "api.GetRepositoryRequest",
        &api::GetRepositoryRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
        },
        &[1],
    );
    assert_tags(
        "api.GetRepositoryResponse",
        &api::GetRepositoryResponse {
            repository: Some(repo.clone()),
        },
        &[1],
    );
    assert_tags(
        "api.ListRepositoriesRequest",
        &api::ListRepositoriesRequest {
            limit: 10,
            page_token: "cursor".to_string(),
            prefix: "acme/".to_string(),
        },
        &[1, 2, 3],
    );
    assert_tags(
        "api.ListRepositoriesResponse",
        &api::ListRepositoriesResponse {
            repositories: vec![repo.clone()],
            next_page_token: "next".to_string(),
        },
        &[1, 2],
    );
    assert_tags(
        "api.DeleteRepositoryRequest",
        &api::DeleteRepositoryRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
        },
        &[1],
    );
    let _empty_delete_response = api::DeleteRepositoryResponse {};
    assert_tags(
        "api.SetDefaultBranchRequest",
        &api::SetDefaultBranchRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            default_branch: "refs/heads/trunk".to_string(),
        },
        &[1, 2],
    );
    assert_tags(
        "api.SetDefaultBranchResponse",
        &api::SetDefaultBranchResponse {
            repository: Some(repo),
        },
        &[1],
    );

    let reference = api::Ref {
        name: "refs/heads/main".to_string(),
        object_id: Some(ObjectId {
            hex: "a".repeat(40),
        }),
        updated_at: Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
    };
    assert_tags("api.Ref", &reference, &[1, 2, 3]);
    assert_tags(
        "api.ListRefsRequest",
        &api::ListRefsRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            prefixes: vec!["refs/heads/".to_string()],
        },
        &[1, 2],
    );
    assert_tags(
        "api.ListRefsResponse",
        &api::ListRefsResponse {
            refs: vec![reference],
            default_branch: "refs/heads/main".to_string(),
        },
        &[1, 2],
    );

    let update = api::RefUpdate {
        refname: "refs/heads/main".to_string(),
        old_object_id: Some(ObjectId {
            hex: "a".repeat(40),
        }),
        new_object_id: Some(ObjectId {
            hex: "b".repeat(40),
        }),
    };
    assert_tags("api.RefUpdate", &update, &[1, 2, 3]);
    assert_tags(
        "api.UpdateRefsRequest",
        &api::UpdateRefsRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            updates: vec![update],
            atomic: true,
        },
        &[1, 2, 3],
    );

    let rejection = api::ref_update_outcome::Rejection {
        reason: api::ref_update_outcome::rejection::Reason::Policy as i32,
        message: "protected branch".to_string(),
    };
    assert_tags("api.RefUpdateOutcome.Rejection", &rejection, &[1, 2]);
    let outcome = api::RefUpdateOutcome {
        refname: "refs/heads/main".to_string(),
        rejection: Some(rejection),
    };
    assert_tags("api.RefUpdateOutcome", &outcome, &[1, 2]);
    assert_tags(
        "api.UpdateRefsResponse",
        &api::UpdateRefsResponse {
            outcomes: vec![outcome],
        },
        &[1],
    );

    assert_tags(
        "api.IsAncestorRequest",
        &api::IsAncestorRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            ancestor_commit_id: Some(ObjectId {
                hex: "a".repeat(40),
            }),
            descendant_commit_id: Some(ObjectId {
                hex: "b".repeat(40),
            }),
        },
        &[1, 2, 3],
    );
    assert_tags(
        "api.IsAncestorResponse",
        &api::IsAncestorResponse { is_ancestor: true },
        &[1],
    );
}

#[test]
fn object_and_commit_wire_contract_matches_enroute_v0_4_2() {
    assert_enum_values!(
        api::ObjectKind,
        [
            (Unspecified, 0, "OBJECT_KIND_UNSPECIFIED"),
            (Commit, 1, "OBJECT_KIND_COMMIT"),
            (Tree, 2, "OBJECT_KIND_TREE"),
            (Blob, 3, "OBJECT_KIND_BLOB"),
            (Tag, 4, "OBJECT_KIND_TAG"),
        ]
    );
    assert_enum_values!(
        api::FileMode,
        [
            (Unspecified, 0, "FILE_MODE_UNSPECIFIED"),
            (Regular, 1, "FILE_MODE_REGULAR"),
            (Executable, 2, "FILE_MODE_EXECUTABLE"),
            (Symlink, 3, "FILE_MODE_SYMLINK"),
        ]
    );

    let revision = api::Revision {
        spec: "main~1".to_string(),
    };
    assert_tags("api.Revision", &revision, &[1]);
    let object_id = Some(ObjectId {
        hex: "a".repeat(40),
    });
    let resolved = api::ResolvedRevision {
        object_id: object_id.clone(),
        refname: "refs/heads/main".to_string(),
    };
    assert_tags("api.ResolvedRevision", &resolved, &[1, 2]);
    let timestamp = Some(prost_types::Timestamp {
        seconds: 1_700_000_000,
        nanos: 0,
    });
    let identity = api::Identity {
        name: "Ada Lovelace".to_string(),
        email: "ada@example.test".to_string(),
        timestamp,
        utc_offset_seconds: 3600,
    };
    assert_tags("api.Identity", &identity, &[1, 2, 3, 4]);

    assert_tags(
        "api.GetObjectRequest",
        &api::GetObjectRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            object_id: object_id.clone(),
            revision: Some(revision.clone()),
        },
        &[1, 2, 3],
    );
    let object_header = api::ObjectHeader {
        kind: api::ObjectKind::Blob as i32,
        size: 5,
        resolved: Some(resolved.clone()),
    };
    assert_tags("api.ObjectHeader", &object_header, &[1, 2, 3]);
    assert_tags(
        "api.GetObjectResponse.header",
        &api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Header(object_header)),
        },
        &[1],
    );
    assert_tags(
        "api.GetObjectResponse.data",
        &api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Data(b"hello".to_vec())),
        },
        &[2],
    );

    assert_tags(
        "api.StatObjectsRequest",
        &api::StatObjectsRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            object_ids: vec![ObjectId {
                hex: "a".repeat(40),
            }],
        },
        &[1, 2],
    );
    let stat_object = api::StatObject {
        kind: api::ObjectKind::Blob as i32,
        size: 5,
    };
    assert_tags("api.StatObject", &stat_object, &[1, 2]);
    assert_tags(
        "api.StatObjectsResponse",
        &api::StatObjectsResponse {
            objects: vec![stat_object],
        },
        &[1],
    );

    assert_tags(
        "api.ListTreeRequest",
        &api::ListTreeRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            object_id: object_id.clone(),
            path: "src".to_string(),
            depth: 1,
            submodules: true,
            limit: 50,
            page_token: "token".to_string(),
            revision: Some(revision.clone()),
        },
        &[1, 2, 3, 4, 5, 6, 7, 8],
    );
    let tree_entry = api::TreeEntry {
        path: "src/lib.rs".to_string(),
        kind: api::ObjectKind::Blob as i32,
        object_id: object_id.clone(),
        file_mode: api::FileMode::Regular as i32,
        size: 12,
    };
    assert_tags("api.TreeEntry", &tree_entry, &[1, 2, 3, 4, 5]);
    assert_tags(
        "api.ListTreeResponse",
        &api::ListTreeResponse {
            entries: vec![tree_entry],
            truncated: true,
            next_page_token: "next".to_string(),
            resolved: Some(resolved.clone()),
        },
        &[1, 2, 3, 4],
    );

    let commit = api::Commit {
        commit_id: object_id.clone(),
        parent_commit_ids: vec![
            ObjectId {
                hex: "b".repeat(40),
            },
            ObjectId {
                hex: "c".repeat(40),
            },
        ],
        tree_id: Some(ObjectId {
            hex: "d".repeat(40),
        }),
        author: Some(identity.clone()),
        committer: Some(identity.clone()),
        summary: "Add feature".to_string(),
        body: "Body text".to_string(),
    };
    assert_tags("api.Commit", &commit, &[1, 2, 3, 4, 5, 6, 7]);
    assert_tags(
        "api.ListCommitsRequest",
        &api::ListCommitsRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            commit_id: object_id.clone(),
            limit: 25,
            page_token: "cursor".to_string(),
            revision: Some(revision.clone()),
            path: "src/lib.rs".to_string(),
        },
        &[1, 2, 3, 4, 5, 6],
    );
    assert_tags(
        "api.ListCommitsResponse",
        &api::ListCommitsResponse {
            commits: vec![commit],
            next_page_token: "next".to_string(),
            resolved: Some(resolved.clone()),
        },
        &[1, 2, 3],
    );

    assert_tags(
        "api.DiffCommitRequest",
        &api::DiffCommitRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            commit_id: object_id.clone(),
            base_commit_id: object_id.clone(),
            revision: Some(revision.clone()),
            base_revision: Some(revision),
            paths: vec!["src/lib.rs".to_string()],
            renames: Some(api::RenameDetection {
                min_similarity_percent: 80,
            }),
        },
        &[1, 2, 3, 4, 5, 6, 7],
    );
    assert_tags(
        "api.RenameDetection",
        &api::RenameDetection {
            min_similarity_percent: 80,
        },
        &[1],
    );
    let file_change = api::FileChange {
        path: "src/new.rs".to_string(),
        old_object_id: object_id.clone(),
        new_object_id: object_id.clone(),
        old_kind: api::ObjectKind::Blob as i32,
        new_kind: api::ObjectKind::Blob as i32,
        old_mode: api::FileMode::Regular as i32,
        new_mode: api::FileMode::Executable as i32,
        old_size: Some(10),
        new_size: Some(20),
        old_path: "src/old.rs".to_string(),
        similarity_percent: 90,
    };
    assert_tags(
        "api.FileChange",
        &file_change,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    );
    assert_tags(
        "api.DiffCommitResponse",
        &api::DiffCommitResponse {
            changes: vec![file_change],
            truncated: true,
            resolved: Some(resolved.clone()),
            base_resolved: Some(resolved.clone()),
            renames_incomplete: true,
        },
        &[1, 2, 3, 4, 5],
    );

    assert_tags(
        "api.FindMergeBasesRequest",
        &api::FindMergeBasesRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            commit_id_a: object_id.clone(),
            commit_id_b: object_id.clone(),
            revision_a: Some(api::Revision {
                spec: "main".to_string(),
            }),
            revision_b: Some(api::Revision {
                spec: "feature".to_string(),
            }),
        },
        &[1, 2, 3, 4, 5],
    );
    assert_tags(
        "api.FindMergeBasesResponse",
        &api::FindMergeBasesResponse {
            base_commit_ids: vec![ObjectId {
                hex: "e".repeat(40),
            }],
            exhausted: true,
            resolved_a: Some(resolved.clone()),
            resolved_b: Some(resolved),
        },
        &[1, 2, 3, 4],
    );

    let expected_old = api::ExpectedOldCommit {
        expectation: Some(api::expected_old_commit::Expectation::CommitId(ObjectId {
            hex: "f".repeat(40),
        })),
    };
    assert_tags("api.ExpectedOldCommit.commit_id", &expected_old, &[1]);
    let expected_absent = api::ExpectedOldCommit {
        expectation: Some(api::expected_old_commit::Expectation::Absent(
            api::expected_old_commit::Absent {},
        )),
    };
    assert_tags("api.ExpectedOldCommit.absent", &expected_absent, &[2]);
    let _empty_absent = api::expected_old_commit::Absent {};

    let put_file = api::PutFile {
        content: b"hello".to_vec(),
        mode: api::FileMode::Regular as i32,
    };
    assert_tags("api.PutFile", &put_file, &[1, 2]);
    let _empty_delete_file = api::DeleteFile {};
    let put_change = api::PathChange {
        path: "src/lib.rs".to_string(),
        change: Some(api::path_change::Change::Put(put_file)),
    };
    assert_tags("api.PathChange.put", &put_change, &[1, 2]);
    let delete_change = api::PathChange {
        path: "src/old.rs".to_string(),
        change: Some(api::path_change::Change::Delete(api::DeleteFile {})),
    };
    assert_tags("api.PathChange.delete", &delete_change, &[1, 3]);

    assert_tags(
        "api.CreateCommitRequest",
        &api::CreateCommitRequest {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            branch: "refs/heads/main".to_string(),
            expected_old_commit: Some(expected_old),
            message: "Update config".to_string(),
            author: Some(identity.clone()),
            committer: Some(identity),
            changes: vec![put_change, delete_change],
        },
        &[1, 2, 3, 4, 5, 6, 7],
    );
    assert_tags(
        "api.CreateCommitResponse",
        &api::CreateCommitResponse {
            commit_id: object_id.clone(),
            tree_id: object_id.clone(),
            parent_commit_id: object_id,
        },
        &[1, 2, 3],
    );
}

// ── hook signature framing ────────────────────────────────────────────────

const ENROUTE_TEST_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
    MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=\n\
    -----END PUBLIC KEY-----\n";

fn enroute_test_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-digest",
        "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"
            .parse()
            .expect("digest header"),
    );
    headers.insert(
        "signature-input",
        r#"sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U""#
            .parse()
            .expect("signature-input header"),
    );
    headers.insert(
        "signature",
        "sig1=:szerawmIvPHHZZJI/5wM+7a5l9CSpl34E2JgSeQFLfZIrF9MgJ28y7BGGG6sbYQineXZm83p3K3SKMkhu7g6DQ==:"
            .parse()
            .expect("signature header"),
    );
    headers
}

fn enroute_test_covered() -> Covered<'static> {
    Covered {
        method: "POST",
        authority: "example.com",
        path: "/api/enroute/hooks",
        body: b"hello",
    }
}

#[test]
fn hook_signature_enroute_vector_and_skew_window() {
    assert_eq!(hook_sig::MAX_SKEW_SECS, 300);
    assert_eq!(hook_sig::CONTENT_DIGEST_HEADER, "content-digest");
    assert_eq!(hook_sig::SIGNATURE_INPUT_HEADER, "signature-input");
    assert_eq!(hook_sig::SIGNATURE_HEADER, "signature");
    assert_eq!(
        hook_sig::content_digest(b"hello"),
        "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"
    );

    let key = HookVerifyingKey::from_pem(ENROUTE_TEST_PUBLIC_KEY).expect("test key");
    assert_eq!(key.keyid(), "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U");
    let covered = enroute_test_covered();
    let headers = enroute_test_headers();
    for now in [
        1_700_000_000,
        1_700_000_000 + hook_sig::MAX_SKEW_SECS,
        1_700_000_000 - hook_sig::MAX_SKEW_SECS,
    ] {
        hook_sig::verify(std::slice::from_ref(&key), &covered, &headers, now)
            .unwrap_or_else(|error| panic!("verification at {now} failed: {error}"));
    }
    let after = hook_sig::verify(
        std::slice::from_ref(&key),
        &covered,
        &headers,
        1_700_000_301,
    )
    .expect_err("a signature 301 seconds old is rejected");
    assert!(
        matches!(after, HookSigError::Skewed(301)),
        "unexpected error: {after:?}"
    );
    let before = hook_sig::verify(
        std::slice::from_ref(&key),
        &covered,
        &headers,
        1_699_999_699,
    )
    .expect_err("a signature 301 seconds in the future is rejected");
    assert!(
        matches!(before, HookSigError::Skewed(301)),
        "unexpected error: {before:?}"
    );

    let wrong_method = Covered {
        method: "PUT",
        ..covered
    };
    assert!(
        hook_sig::verify(
            std::slice::from_ref(&key),
            &wrong_method,
            &headers,
            1_700_000_000
        )
        .is_err()
    );
    let wrong_authority = Covered {
        authority: "other.example",
        ..covered
    };
    assert!(
        hook_sig::verify(
            std::slice::from_ref(&key),
            &wrong_authority,
            &headers,
            1_700_000_000
        )
        .is_err()
    );
    let wrong_path = Covered {
        path: "/api/enroute/hooks/other",
        ..covered
    };
    assert!(
        hook_sig::verify(
            std::slice::from_ref(&key),
            &wrong_path,
            &headers,
            1_700_000_000
        )
        .is_err()
    );
    let wrong_body = Covered {
        body: b"hello!",
        ..covered
    };
    let digest_error = hook_sig::verify(
        std::slice::from_ref(&key),
        &wrong_body,
        &headers,
        1_700_000_000,
    )
    .expect_err("a body change fails the digest check");
    assert!(matches!(digest_error, HookSigError::Digest));
}

#[test]
fn hook_signature_requires_exact_four_component_coverage() {
    let key = HookVerifyingKey::from_pem(ENROUTE_TEST_PUBLIC_KEY).expect("test key");
    let covered = enroute_test_covered();
    let alternatives = [
        r#"sig1=("@authority" "@method" "@path" "content-digest");created=1700000000;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U""#,
        r#"sig1=("@method" "@authority" "@path");created=1700000000;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U""#,
        r#"sig1=("@method" "@authority" "@path" "content-digest" "@query");created=1700000000;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U""#,
        r#"sig1=("@method";req "@authority" "@path" "content-digest");created=1700000000;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U""#,
    ];
    for signature_input in alternatives {
        let mut headers = enroute_test_headers();
        headers.insert(
            "signature-input",
            signature_input.parse().expect("signature-input value"),
        );
        let error = hook_sig::verify(
            std::slice::from_ref(&key),
            &covered,
            &headers,
            1_700_000_000,
        )
        .expect_err("a different covered component list is rejected");
        assert!(
            matches!(error, HookSigError::Coverage(_)),
            "unexpected error for {signature_input}: {error:?}"
        );
    }
}

#[test]
fn hook_signature_signer_emits_the_enroute_headers() -> Result<()> {
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let pem = signing_key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)?;
    let key = HookVerifyingKey::from_pem(&pem)?;
    let covered = Covered {
        method: "POST",
        authority: "grit.example:8080",
        path: "/api/enroute/hooks",
        body: b"payload",
    };
    let headers = hook_sig::sign_headers(&signing_key, &covered);
    assert_eq!(
        headers
            .get("content-digest")
            .and_then(|value| value.to_str().ok()),
        Some(hook_sig::content_digest(b"payload").as_str())
    );
    let signature_input = headers
        .get("signature-input")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| anyhow!("signature-input header missing"))?;
    let prefix = "sig1=(\"@method\" \"@authority\" \"@path\" \"content-digest\");created=";
    assert!(signature_input.starts_with(prefix), "{signature_input}");
    assert!(
        signature_input.contains(&format!(";keyid=\"{}\"", key.keyid())),
        "{signature_input}"
    );
    assert!(headers.get("signature").is_some());

    let now = hook_sig::now_unix_secs();
    hook_sig::verify(&[key], &covered, &headers, now)?;
    Ok(())
}

#[test]
fn hook_signature_reports_missing_headers_unknown_key_and_mismatch() {
    let key = HookVerifyingKey::from_pem(ENROUTE_TEST_PUBLIC_KEY).expect("test key");
    let covered = enroute_test_covered();

    let missing_all = hook_sig::verify(
        std::slice::from_ref(&key),
        &covered,
        &HeaderMap::new(),
        1_700_000_000,
    )
    .expect_err("missing signature-input is rejected");
    assert!(
        matches!(missing_all, HookSigError::MissingHeader("signature-input")),
        "unexpected error: {missing_all:?}"
    );

    let mut no_digest = enroute_test_headers();
    no_digest.remove("content-digest");
    let missing_digest = hook_sig::verify(
        std::slice::from_ref(&key),
        &covered,
        &no_digest,
        1_700_000_000,
    )
    .expect_err("missing content-digest is rejected");
    assert!(
        matches!(
            missing_digest,
            HookSigError::MissingHeader("content-digest")
        ),
        "unexpected error: {missing_digest:?}"
    );

    let mut no_signature = enroute_test_headers();
    no_signature.remove("signature");
    let missing_signature = hook_sig::verify(
        std::slice::from_ref(&key),
        &covered,
        &no_signature,
        1_700_000_000,
    )
    .expect_err("missing signature is rejected");
    assert!(
        matches!(missing_signature, HookSigError::MissingHeader("signature")),
        "unexpected error: {missing_signature:?}"
    );

    let mut unknown_key_headers = enroute_test_headers();
    unknown_key_headers.insert(
        "signature-input",
        r#"sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="unknown-key""#
            .parse()
            .expect("signature-input value"),
    );
    let unknown_key = hook_sig::verify(
        std::slice::from_ref(&key),
        &covered,
        &unknown_key_headers,
        1_700_000_000,
    )
    .expect_err("unknown key id is rejected");
    assert!(
        matches!(unknown_key, HookSigError::UnknownKey(ref keyid) if keyid == "unknown-key"),
        "unexpected error: {unknown_key:?}"
    );

    let mut wrong_signature = enroute_test_headers();
    wrong_signature.insert(
        "signature",
        format!(
            "sig1=:{}:",
            base64::engine::general_purpose::STANDARD.encode([0u8; 64])
        )
        .parse()
        .expect("signature value"),
    );
    let mismatch = hook_sig::verify(&[key], &covered, &wrong_signature, 1_700_000_000)
        .expect_err("a wrong signature is rejected");
    assert!(
        matches!(mismatch, HookSigError::Mismatch),
        "unexpected error: {mismatch:?}"
    );
}

#[test]
fn hook_endpoint_url_authority_and_path_follow_enroute_rules() -> Result<()> {
    assert_eq!(
        hook_sig::authority_and_path("https://grit.example/api/enroute/hooks")?,
        ("grit.example".to_string(), "/api/enroute/hooks".to_string())
    );
    assert_eq!(
        hook_sig::authority_and_path("https://grit.example:8443/api/enroute/hooks")?,
        (
            "grit.example:8443".to_string(),
            "/api/enroute/hooks".to_string()
        )
    );
    assert_eq!(
        hook_sig::authority_and_path("http://grit.example:8080")?,
        ("grit.example:8080".to_string(), "/".to_string())
    );
    assert!(matches!(
        hook_sig::authority_and_path("not a url"),
        Err(HookSigError::BadKey)
    ));
    Ok(())
}

// ── signed hook endpoint framing ──────────────────────────────────────────

async fn post_raw_hook(
    router: &Router,
    headers: HeaderMap,
    body: Vec<u8>,
) -> Result<(StatusCode, HeaderMap, Vec<u8>)> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/api/enroute/hooks");
    for (name, value) in headers.iter() {
        builder = builder.header(name, value);
    }
    let request = builder.body(Body::from(body))?;
    let response = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|never| anyhow!("router is infallible: {never:?}"))?;
    let status = response.status();
    let response_headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, response_headers, body.to_vec()))
}

#[tokio::test]
async fn signed_hook_endpoint_rejects_bad_framing_and_accepts_enroute_messages() -> Result<()> {
    let harness = common::Harness::new()?;
    let request = hook::HookRequest {
        call: Some(hook::hook_request::Call::Authorize(
            hook::AuthorizeRequest {
                repo_path: "/missing/missing".to_string(),
                headers: Vec::new(),
                access: hook::Access::Read as i32,
            },
        )),
    };
    let body = request.encode_to_vec();
    let headers = harness.signer.sign_headers(&body)?;
    let (status, response_headers, response_body) =
        post_raw_hook(&harness.router, headers.clone(), body.clone()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        response_headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/x-protobuf")
    );
    let response = hook::HookResponse::decode(response_body.as_slice())?;
    let Some(hook::hook_response::Answer::Authorize(authorize)) = response.answer else {
        return Err(anyhow!("expected an authorize hook answer"));
    };
    let Some(hook::authorize_response::Outcome::Denied(denied)) = authorize.outcome else {
        return Err(anyhow!("expected the missing repository to be denied"));
    };
    assert_eq!(denied.denial, hook::Denial::NotFound as i32);

    let (status, _, _) = post_raw_hook(&harness.router, HeaderMap::new(), body.clone()).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let wrong_path_headers =
        harness
            .signer
            .sign_headers_for("POST", "grit.test", "/api/enroute/other", &body)?;
    let (status, _, _) = post_raw_hook(&harness.router, wrong_path_headers, body.clone()).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let wrong_authority_headers =
        harness
            .signer
            .sign_headers_for("POST", "other.test", "/api/enroute/hooks", &body)?;
    let (status, _, _) =
        post_raw_hook(&harness.router, wrong_authority_headers, body.clone()).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let wrong_method_headers =
        harness
            .signer
            .sign_headers_for("GET", "grit.test", "/api/enroute/hooks", &body)?;
    let (status, _, _) = post_raw_hook(&harness.router, wrong_method_headers, body.clone()).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = post_raw_hook(&harness.router, headers, b"tampered".to_vec()).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let malformed = b"\xff\xff\xff".to_vec();
    let malformed_headers = harness.signer.sign_headers(&malformed)?;
    let (status, _, response_body) =
        post_raw_hook(&harness.router, malformed_headers, malformed).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        String::from_utf8_lossy(&response_body),
        "malformed hook request"
    );
    Ok(())
}

#[tokio::test]
async fn all_four_hook_calls_dispatch_to_matching_response_variants() -> Result<()> {
    let harness = common::Harness::new()?;
    let (_org, repo) =
        common::make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let authorize_response =
        common::authorize(&harness, "/acme/widget", None, hook::Access::Read).await?;
    let granted = common::granted(&authorize_response)?;
    let context = granted.context.clone();
    let key = granted
        .repo
        .as_ref()
        .map(|repo| repo.key.clone())
        .ok_or_else(|| anyhow!("authorize grant has no repo key"))?;
    assert_eq!(key, repo.storage_key);

    let visible = hook::HookRequest {
        call: Some(hook::hook_request::Call::VisibleRefs(
            hook::VisibleRefsRequest {
                repo: Some(RepoKey { key: key.clone() }),
                actor: "anonymous".to_string(),
                access: hook::Access::Read as i32,
                refnames: vec!["refs/heads/main".to_string()],
                context: context.clone(),
            },
        )),
    };
    let outcome = harness.call_hook(&visible).await?;
    assert!(matches!(
        outcome.response.answer,
        Some(hook::hook_response::Answer::VisibleRefs(_))
    ));

    let pre_receive = hook::HookRequest {
        call: Some(hook::hook_request::Call::PreReceive(
            hook::PreReceiveRequest {
                repo: Some(RepoKey { key: key.clone() }),
                actor: "anonymous".to_string(),
                commands: Vec::new(),
                context: context.clone(),
                push_options: Vec::new(),
            },
        )),
    };
    let outcome = harness.call_hook(&pre_receive).await?;
    assert!(matches!(
        outcome.response.answer,
        Some(hook::hook_response::Answer::PreReceive(_))
    ));

    let post_receive = hook::HookRequest {
        call: Some(hook::hook_request::Call::PostReceive(
            hook::PostReceiveRequest {
                repo: Some(RepoKey { key }),
                actor: "anonymous".to_string(),
                commands: Vec::new(),
                context,
                push_options: Vec::new(),
            },
        )),
    };
    let outcome = harness.call_hook(&post_receive).await?;
    assert!(matches!(
        outcome.response.answer,
        Some(hook::hook_response::Answer::PostReceive(_))
    ));
    Ok(())
}

// ── pre-receive RefCommand classification ─────────────────────────────────

#[tokio::test]
async fn pre_receive_classifies_create_update_delete_and_force_per_enroute_contract() -> Result<()>
{
    let harness = common::Harness::new()?;
    let (org, repo) =
        common::make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    add_classifier_binding(&harness, &org, &repo, Action::ContentsWrite)?;
    let classifier = common::identity("classifier", &["repo:maintain"]);
    let context = serde_json::to_vec(&classifier)?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);

    let commands = vec![
        common::ref_command("refs/heads/new", None, Some(&new), false),
        common::ref_command("refs/heads/main", Some(&old), Some(&new), false),
        common::ref_command("refs/heads/main", Some(&old), Some(&new), true),
        common::ref_command("refs/heads/old", Some(&old), None, false),
        common::ref_command("refs/heads/old", Some(&old), None, true),
    ];
    let response = common::pre_receive(
        &harness,
        &repo.storage_key,
        context.clone(),
        commands.clone(),
    )
    .await?;
    assert_judgements(&response, &[true, true, false, false, false]);

    common::add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:classifier",
        Action::RefForce,
        None,
    )?;
    let response = common::pre_receive(
        &harness,
        &repo.storage_key,
        context.clone(),
        commands.clone(),
    )
    .await?;
    assert_judgements(&response, &[true, true, true, false, false]);

    common::add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:classifier",
        Action::RefDelete,
        None,
    )?;
    let response = common::pre_receive(&harness, &repo.storage_key, context, commands).await?;
    assert_judgements(&response, &[true, true, true, true, true]);

    // A delete is classified from the missing new object id before the force
    // flag is considered, matching Enroute's caution about delete commands.
    let (_delete_org, delete_repo) =
        common::make_simple_repo(&harness.store, "delete-only", VisibilityPreset::Private)?;
    let delete_org = harness
        .store
        .find_org("acme")?
        .ok_or_else(|| anyhow!("acme org missing"))?;
    common::add_binding(
        &harness.store,
        &delete_org,
        Some(&delete_repo),
        "user:delete-only",
        Action::RefDelete,
        None,
    )?;
    let delete_context = serde_json::to_vec(&common::identity("delete-only", &["repo:maintain"]))?;
    let response = common::pre_receive(
        &harness,
        &delete_repo.storage_key,
        delete_context,
        vec![
            common::ref_command("refs/heads/create", None, Some(&new), false),
            common::ref_command("refs/heads/old", Some(&old), None, false),
        ],
    )
    .await?;
    assert_judgements(&response, &[false, true]);
    Ok(())
}

fn add_classifier_binding(
    harness: &common::Harness,
    org: &grit::model::OrgRecord,
    repo: &grit::model::RepoRecord,
    action: Action,
) -> Result<()> {
    common::add_binding(
        &harness.store,
        org,
        Some(repo),
        "user:classifier",
        action,
        None,
    )?;
    Ok(())
}

fn assert_judgements(response: &hook::PreReceiveResponse, allowed: &[bool]) {
    assert_eq!(response.judgements.len(), allowed.len());
    for (judgement, expected_allow) in response.judgements.iter().zip(allowed) {
        let expected = if *expected_allow {
            hook::Judgement::Allow
        } else {
            hook::Judgement::Refuse
        };
        assert_eq!(
            judgement.judgement, expected as i32,
            "judgement for {}",
            judgement.refname
        );
        if *expected_allow {
            assert!(judgement.reason.is_empty());
        } else {
            assert!(!judgement.reason.trim().is_empty());
        }
    }
}

// ── in-process fake Enroute gRPC server ───────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
enum RecordedCall {
    CreateRepository(api::CreateRepositoryRequest),
    GetRepository(api::GetRepositoryRequest),
    ListRepositories(api::ListRepositoriesRequest),
    DeleteRepository(api::DeleteRepositoryRequest),
    SetDefaultBranch(api::SetDefaultBranchRequest),
    ListRefs(api::ListRefsRequest),
    UpdateRefs(api::UpdateRefsRequest),
    IsAncestor(api::IsAncestorRequest),
    GetObject(api::GetObjectRequest),
    StatObjects(api::StatObjectsRequest),
    ListTree(api::ListTreeRequest),
    ListCommits(api::ListCommitsRequest),
    DiffCommit(api::DiffCommitRequest),
    FindMergeBases(api::FindMergeBasesRequest),
    CreateCommit(api::CreateCommitRequest),
}

#[derive(Clone)]
struct FakeResponses {
    repository: api::Repository,
    list_repositories: api::ListRepositoriesResponse,
    list_refs: api::ListRefsResponse,
    update_refs_outcomes: Vec<api::RefUpdateOutcome>,
    is_ancestor: bool,
    stat_objects: api::StatObjectsResponse,
    list_tree_pages: Vec<api::ListTreeResponse>,
    list_commits_pages: Vec<api::ListCommitsResponse>,
    object_pages: Vec<api::GetObjectResponse>,
    diff_pages: Vec<api::DiffCommitResponse>,
    merge_bases: api::FindMergeBasesResponse,
    create_commit: api::CreateCommitResponse,
    error: Option<(tonic::Code, String)>,
}

impl Default for FakeResponses {
    fn default() -> Self {
        let repository = api::Repository {
            repo: Some(RepoKey {
                key: "acme/widgets".to_string(),
            }),
            default_branch: "refs/heads/main".to_string(),
            last_push: None,
            object_format: api::ObjectFormat::Sha1 as i32,
        };
        Self {
            list_repositories: api::ListRepositoriesResponse {
                repositories: vec![repository.clone()],
                next_page_token: String::new(),
            },
            repository,
            list_refs: api::ListRefsResponse {
                refs: Vec::new(),
                default_branch: "refs/heads/main".to_string(),
            },
            update_refs_outcomes: Vec::new(),
            is_ancestor: false,
            stat_objects: api::StatObjectsResponse::default(),
            list_tree_pages: Vec::new(),
            list_commits_pages: Vec::new(),
            object_pages: Vec::new(),
            diff_pages: Vec::new(),
            merge_bases: api::FindMergeBasesResponse::default(),
            create_commit: api::CreateCommitResponse::default(),
            error: None,
        }
    }
}

#[derive(Clone)]
struct FakeEnroute {
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    responses: Arc<Mutex<FakeResponses>>,
}

impl FakeEnroute {
    fn record(&self, call: RecordedCall) {
        self.calls
            .lock()
            .expect("fake calls lock poisoned")
            .push(call);
    }

    fn take_error(&self) -> Option<tonic::Status> {
        self.responses
            .lock()
            .expect("fake responses lock poisoned")
            .error
            .take()
            .map(|(code, message)| tonic::Status::new(code, message))
    }
}

type ResponseStream<T> = BoxStream<'static, Result<T, tonic::Status>>;

fn response_stream<T: Send + 'static>(items: Vec<T>) -> ResponseStream<T> {
    let results: Vec<Result<T, tonic::Status>> = items.into_iter().map(Ok).collect();
    Box::pin(stream::iter(results))
}

#[async_trait]
impl api::repository_service_server::RepositoryService for FakeEnroute {
    async fn create_repository(
        &self,
        request: tonic::Request<api::CreateRepositoryRequest>,
    ) -> Result<tonic::Response<api::CreateRepositoryResponse>, tonic::Status> {
        self.record(RecordedCall::CreateRepository(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let repository = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .repository
            .clone();
        Ok(tonic::Response::new(api::CreateRepositoryResponse {
            repository: Some(repository),
        }))
    }

    async fn get_repository(
        &self,
        request: tonic::Request<api::GetRepositoryRequest>,
    ) -> Result<tonic::Response<api::GetRepositoryResponse>, tonic::Status> {
        self.record(RecordedCall::GetRepository(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let repository = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .repository
            .clone();
        Ok(tonic::Response::new(api::GetRepositoryResponse {
            repository: Some(repository),
        }))
    }

    async fn list_repositories(
        &self,
        request: tonic::Request<api::ListRepositoriesRequest>,
    ) -> Result<tonic::Response<api::ListRepositoriesResponse>, tonic::Status> {
        self.record(RecordedCall::ListRepositories(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let response = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .list_repositories
            .clone();
        Ok(tonic::Response::new(response))
    }

    async fn delete_repository(
        &self,
        request: tonic::Request<api::DeleteRepositoryRequest>,
    ) -> Result<tonic::Response<api::DeleteRepositoryResponse>, tonic::Status> {
        self.record(RecordedCall::DeleteRepository(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        Ok(tonic::Response::new(api::DeleteRepositoryResponse {}))
    }

    async fn set_default_branch(
        &self,
        request: tonic::Request<api::SetDefaultBranchRequest>,
    ) -> Result<tonic::Response<api::SetDefaultBranchResponse>, tonic::Status> {
        let request = request.into_inner();
        let default_branch = request.default_branch.clone();
        self.record(RecordedCall::SetDefaultBranch(request));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let mut repository = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .repository
            .clone();
        repository.default_branch = default_branch;
        Ok(tonic::Response::new(api::SetDefaultBranchResponse {
            repository: Some(repository),
        }))
    }
}

#[async_trait]
impl api::ref_service_server::RefService for FakeEnroute {
    async fn list_refs(
        &self,
        request: tonic::Request<api::ListRefsRequest>,
    ) -> Result<tonic::Response<api::ListRefsResponse>, tonic::Status> {
        self.record(RecordedCall::ListRefs(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let response = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .list_refs
            .clone();
        Ok(tonic::Response::new(response))
    }

    async fn update_refs(
        &self,
        request: tonic::Request<api::UpdateRefsRequest>,
    ) -> Result<tonic::Response<api::UpdateRefsResponse>, tonic::Status> {
        self.record(RecordedCall::UpdateRefs(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let outcomes = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .update_refs_outcomes
            .clone();
        Ok(tonic::Response::new(api::UpdateRefsResponse { outcomes }))
    }

    async fn is_ancestor(
        &self,
        request: tonic::Request<api::IsAncestorRequest>,
    ) -> Result<tonic::Response<api::IsAncestorResponse>, tonic::Status> {
        self.record(RecordedCall::IsAncestor(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let is_ancestor = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .is_ancestor;
        Ok(tonic::Response::new(api::IsAncestorResponse {
            is_ancestor,
        }))
    }
}

#[async_trait]
impl api::object_service_server::ObjectService for FakeEnroute {
    type GetObjectStream = ResponseStream<api::GetObjectResponse>;
    type ListTreeStream = ResponseStream<api::ListTreeResponse>;
    type ListCommitsStream = ResponseStream<api::ListCommitsResponse>;
    type DiffCommitStream = ResponseStream<api::DiffCommitResponse>;

    async fn get_object(
        &self,
        request: tonic::Request<api::GetObjectRequest>,
    ) -> Result<tonic::Response<Self::GetObjectStream>, tonic::Status> {
        self.record(RecordedCall::GetObject(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let pages = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .object_pages
            .clone();
        Ok(tonic::Response::new(response_stream(pages)))
    }

    async fn stat_objects(
        &self,
        request: tonic::Request<api::StatObjectsRequest>,
    ) -> Result<tonic::Response<api::StatObjectsResponse>, tonic::Status> {
        self.record(RecordedCall::StatObjects(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let response = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .stat_objects
            .clone();
        Ok(tonic::Response::new(response))
    }

    async fn list_tree(
        &self,
        request: tonic::Request<api::ListTreeRequest>,
    ) -> Result<tonic::Response<Self::ListTreeStream>, tonic::Status> {
        self.record(RecordedCall::ListTree(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let pages = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .list_tree_pages
            .clone();
        Ok(tonic::Response::new(response_stream(pages)))
    }

    async fn list_commits(
        &self,
        request: tonic::Request<api::ListCommitsRequest>,
    ) -> Result<tonic::Response<Self::ListCommitsStream>, tonic::Status> {
        self.record(RecordedCall::ListCommits(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let pages = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .list_commits_pages
            .clone();
        Ok(tonic::Response::new(response_stream(pages)))
    }

    async fn diff_commit(
        &self,
        request: tonic::Request<api::DiffCommitRequest>,
    ) -> Result<tonic::Response<Self::DiffCommitStream>, tonic::Status> {
        self.record(RecordedCall::DiffCommit(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let pages = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .diff_pages
            .clone();
        Ok(tonic::Response::new(response_stream(pages)))
    }

    async fn find_merge_bases(
        &self,
        request: tonic::Request<api::FindMergeBasesRequest>,
    ) -> Result<tonic::Response<api::FindMergeBasesResponse>, tonic::Status> {
        self.record(RecordedCall::FindMergeBases(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let response = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .merge_bases
            .clone();
        Ok(tonic::Response::new(response))
    }
}

#[async_trait]
impl api::commit_service_server::CommitService for FakeEnroute {
    async fn create_commit(
        &self,
        request: tonic::Request<api::CreateCommitRequest>,
    ) -> Result<tonic::Response<api::CreateCommitResponse>, tonic::Status> {
        self.record(RecordedCall::CreateCommit(request.into_inner()));
        if let Some(status) = self.take_error() {
            return Err(status);
        }
        let response = self
            .responses
            .lock()
            .expect("fake responses lock poisoned")
            .create_commit
            .clone();
        Ok(tonic::Response::new(response))
    }
}

#[derive(Clone)]
struct RecordingLayer {
    paths: Arc<Mutex<Vec<String>>>,
}

impl<S> Layer<S> for RecordingLayer {
    type Service = RecordingService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RecordingService {
            inner,
            paths: self.paths.clone(),
        }
    }
}

#[derive(Clone)]
struct RecordingService<S> {
    inner: S,
    paths: Arc<Mutex<Vec<String>>>,
}

impl<S, B> tower::Service<Request<B>> for RecordingService<S>
where
    S: tower::Service<Request<B>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        self.paths
            .lock()
            .expect("path recording lock poisoned")
            .push(request.uri().path().to_string());
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move { inner.call(request).await })
    }
}

struct RunningFake {
    addr: SocketAddr,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    paths: Arc<Mutex<Vec<String>>>,
    responses: Arc<Mutex<FakeResponses>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningFake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningFake {
    async fn start() -> Result<Self> {
        let incoming = TcpIncoming::bind("127.0.0.1:0".parse()?)?;
        let addr = incoming.local_addr()?;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let responses = Arc::new(Mutex::new(FakeResponses::default()));
        let fake = FakeEnroute {
            calls: calls.clone(),
            responses: responses.clone(),
        };
        let mut builder = Server::builder().layer(RecordingLayer {
            paths: paths.clone(),
        });
        let router = builder
            .add_service(api::repository_service_server::RepositoryServiceServer::new(fake.clone()))
            .add_service(api::ref_service_server::RefServiceServer::new(fake.clone()))
            .add_service(api::object_service_server::ObjectServiceServer::new(
                fake.clone(),
            ))
            .add_service(api::commit_service_server::CommitServiceServer::new(fake));
        let task = tokio::spawn(async move {
            let _ = router.serve_with_incoming(incoming).await;
        });
        Ok(Self {
            addr,
            calls,
            paths,
            responses,
            task,
        })
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("fake calls lock poisoned").clone()
    }

    fn paths(&self) -> Vec<String> {
        self.paths.lock().expect("fake paths lock poisoned").clone()
    }

    fn set_error(&self, code: tonic::Code, message: &str) {
        self.responses
            .lock()
            .expect("fake responses lock poisoned")
            .error = Some((code, message.to_string()));
    }
}

fn backend(fake: &RunningFake) -> Result<EnrouteBackend> {
    Ok(EnrouteBackend::connect_lazy(&fake.url())?)
}

fn lazy_channel(fake: &RunningFake) -> Result<Channel> {
    Ok(Endpoint::from_shared(fake.url())?.connect_lazy())
}

// ── EnrouteBackend request/response contract ──────────────────────────────

#[tokio::test]
async fn enroute_backend_repository_rpcs_use_golden_paths_and_fields() -> Result<()> {
    let fake = RunningFake::start().await?;
    let backend = backend(&fake)?;

    backend
        .create_repository("repo-acme-widgets", "refs/heads/trunk")
        .await?;
    backend.delete_repository("repo-acme-widgets").await?;
    backend
        .set_default_branch("repo-acme-widgets", "refs/heads/trunk")
        .await?;

    assert_eq!(
        fake.calls(),
        vec![
            RecordedCall::CreateRepository(api::CreateRepositoryRequest {
                default_branch: "refs/heads/trunk".to_string(),
                repo: Some(RepoKey {
                    key: "repo-acme-widgets".to_string(),
                }),
                object_format: 0,
            }),
            RecordedCall::DeleteRepository(api::DeleteRepositoryRequest {
                repo: Some(RepoKey {
                    key: "repo-acme-widgets".to_string(),
                }),
            }),
            RecordedCall::SetDefaultBranch(api::SetDefaultBranchRequest {
                repo: Some(RepoKey {
                    key: "repo-acme-widgets".to_string(),
                }),
                default_branch: "refs/heads/trunk".to_string(),
            }),
        ]
    );
    assert_eq!(
        fake.paths(),
        vec![
            "/enroute.api.v1alpha1.RepositoryService/CreateRepository",
            "/enroute.api.v1alpha1.RepositoryService/DeleteRepository",
            "/enroute.api.v1alpha1.RepositoryService/SetDefaultBranch",
        ]
    );
    Ok(())
}

#[tokio::test]
async fn enroute_backend_list_refs_maps_refs_and_timestamps() -> Result<()> {
    let fake = RunningFake::start().await?;
    fake.responses.lock().expect("responses lock").list_refs = api::ListRefsResponse {
        default_branch: "refs/heads/trunk".to_string(),
        refs: vec![
            api::Ref {
                name: "refs/heads/trunk".to_string(),
                object_id: Some(ObjectId {
                    hex: "a".repeat(40),
                }),
                updated_at: Some(prost_types::Timestamp {
                    seconds: 1_700_000_000,
                    nanos: 123,
                }),
            },
            api::Ref {
                name: "refs/tags/v1".to_string(),
                object_id: None,
                updated_at: None,
            },
        ],
    };
    let backend = backend(&fake)?;
    let refs = backend.list_refs("repo-acme-widgets").await?;
    assert_eq!(refs.default_branch, "refs/heads/trunk");
    assert_eq!(refs.refs.len(), 2);
    assert_eq!(refs.refs[0].name, "refs/heads/trunk");
    assert_eq!(refs.refs[0].object_id, "a".repeat(40));
    assert_eq!(refs.refs[0].updated_at, Some(1_700_000_000));
    assert_eq!(refs.refs[1].name, "refs/tags/v1");
    assert!(refs.refs[1].object_id.is_empty());
    assert_eq!(refs.refs[1].updated_at, None);
    assert_eq!(
        fake.calls(),
        vec![RecordedCall::ListRefs(api::ListRefsRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            prefixes: Vec::new(),
        })]
    );
    assert_eq!(
        fake.paths(),
        vec!["/enroute.api.v1alpha1.RefService/ListRefs"]
    );
    Ok(())
}

#[tokio::test]
async fn enroute_backend_update_refs_preserves_shapes_and_rejections() -> Result<()> {
    use api::ref_update_outcome::Rejection;
    use api::ref_update_outcome::rejection::Reason;

    let fake = RunningFake::start().await?;
    fake.responses
        .lock()
        .expect("responses lock")
        .update_refs_outcomes = vec![
        api::RefUpdateOutcome {
            refname: "refs/heads/main".to_string(),
            rejection: None,
        },
        rejection_outcome("missing", Reason::MissingObjects, ""),
        rejection_outcome("funny", Reason::FunnyRefname, ""),
        rejection_outcome("non-commit", Reason::NonCommitObject, ""),
        rejection_outcome("policy", Reason::Policy, "protected branch"),
        rejection_outcome("non-ff", Reason::NonFastForward, ""),
        rejection_outcome("exists", Reason::AlreadyExists, ""),
        rejection_outcome("invalid", Reason::InvalidRefname, ""),
        rejection_outcome("atomic", Reason::AtomicFailure, ""),
        rejection_outcome("repeated", Reason::RepeatedRef, ""),
        rejection_outcome("current", Reason::DeleteCurrent, ""),
        rejection_outcome("unspecified", Reason::Unspecified, ""),
        rejection_outcome("unspecified-message", Reason::Unspecified, "custom"),
        api::RefUpdateOutcome {
            refname: "unknown".to_string(),
            rejection: Some(Rejection {
                reason: 99,
                message: String::new(),
            }),
        },
    ];
    let backend = backend(&fake)?;
    let old = "a".repeat(40);
    let new = "b".repeat(40);
    let outcomes = backend
        .update_refs(
            "repo-acme-widgets",
            vec![
                BackendRefUpdate::create("refs/heads/new", &new),
                BackendRefUpdate {
                    refname: "refs/heads/main".to_string(),
                    old_object_id: Some(old.clone()),
                    new_object_id: Some(new.clone()),
                },
                BackendRefUpdate::delete("refs/heads/old", &old),
            ],
            true,
        )
        .await?;

    assert_eq!(
        fake.calls(),
        vec![RecordedCall::UpdateRefs(api::UpdateRefsRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            updates: vec![
                api::RefUpdate {
                    refname: "refs/heads/new".to_string(),
                    old_object_id: None,
                    new_object_id: Some(ObjectId { hex: new.clone() }),
                },
                api::RefUpdate {
                    refname: "refs/heads/main".to_string(),
                    old_object_id: Some(ObjectId { hex: old.clone() }),
                    new_object_id: Some(ObjectId { hex: new }),
                },
                api::RefUpdate {
                    refname: "refs/heads/old".to_string(),
                    old_object_id: Some(ObjectId { hex: old }),
                    new_object_id: None,
                },
            ],
            atomic: true,
        })]
    );
    assert_eq!(
        fake.paths(),
        vec!["/enroute.api.v1alpha1.RefService/UpdateRefs"]
    );
    let rejections: Vec<Option<&str>> = outcomes
        .iter()
        .map(|outcome| outcome.rejection.as_deref())
        .collect();
    assert_eq!(
        rejections,
        vec![
            None,
            Some("missing objects"),
            Some("funny refname"),
            Some("non-commit object"),
            Some("policy rejection: protected branch"),
            Some("non-fast-forward"),
            Some("already exists"),
            Some("invalid refname"),
            Some("atomic failure"),
            Some("repeated ref"),
            Some("delete current branch"),
            Some("unspecified rejection"),
            Some("unspecified rejection: custom"),
            Some("unknown rejection"),
        ]
    );
    assert_eq!(outcomes.len(), 14);
    assert_eq!(outcomes[0].refname, "refs/heads/main");
    assert_eq!(outcomes[4].refname, "policy");
    Ok(())
}

fn rejection_outcome(
    refname: &str,
    reason: api::ref_update_outcome::rejection::Reason,
    message: &str,
) -> api::RefUpdateOutcome {
    api::RefUpdateOutcome {
        refname: refname.to_string(),
        rejection: Some(api::ref_update_outcome::Rejection {
            reason: reason as i32,
            message: message.to_string(),
        }),
    }
}

#[tokio::test]
async fn enroute_backend_list_commits_sends_contract_request_and_maps_stream() -> Result<()> {
    let fake = RunningFake::start().await?;
    let commit_a = api::Commit {
        commit_id: Some(ObjectId {
            hex: "c".repeat(40),
        }),
        parent_commit_ids: vec![
            ObjectId {
                hex: "p".repeat(40),
            },
            ObjectId {
                hex: "q".repeat(40),
            },
        ],
        tree_id: Some(ObjectId {
            hex: "d".repeat(40),
        }),
        author: Some(api::Identity {
            name: "Ada Lovelace".to_string(),
            email: "ada@example.test".to_string(),
            timestamp: Some(prost_types::Timestamp {
                seconds: 1_700_000_000,
                nanos: 5,
            }),
            utc_offset_seconds: 3600,
        }),
        committer: Some(api::Identity {
            name: "Grace Hopper".to_string(),
            email: "grace@example.test".to_string(),
            timestamp: None,
            utc_offset_seconds: -1800,
        }),
        summary: "Add feature".to_string(),
        body: "Body text".to_string(),
    };
    let commit_b = api::Commit {
        commit_id: Some(ObjectId {
            hex: "e".repeat(40),
        }),
        parent_commit_ids: Vec::new(),
        tree_id: Some(ObjectId {
            hex: "f".repeat(40),
        }),
        author: None,
        committer: None,
        summary: "Root".to_string(),
        body: String::new(),
    };
    fake.responses
        .lock()
        .expect("responses lock")
        .list_commits_pages = vec![
        api::ListCommitsResponse {
            commits: vec![commit_a],
            next_page_token: "page-2".to_string(),
            resolved: None,
        },
        api::ListCommitsResponse {
            commits: vec![commit_b],
            next_page_token: String::new(),
            resolved: None,
        },
    ];
    let backend = backend(&fake)?;
    let commits = backend
        .list_commits(
            "repo-acme-widgets",
            "refs/heads/main",
            25,
            Some("src/lib.rs"),
            Some("cursor-1"),
        )
        .await?;
    assert_eq!(
        fake.calls(),
        vec![RecordedCall::ListCommits(api::ListCommitsRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            commit_id: None,
            limit: 25,
            page_token: "cursor-1".to_string(),
            revision: Some(api::Revision {
                spec: "refs/heads/main".to_string(),
            }),
            path: "src/lib.rs".to_string(),
        })]
    );
    assert_eq!(
        fake.paths(),
        vec!["/enroute.api.v1alpha1.ObjectService/ListCommits"]
    );
    assert_eq!(commits.next_page_token, "");
    assert_eq!(commits.commits.len(), 2);
    let first = &commits.commits[0];
    assert_eq!(first.id, "c".repeat(40));
    assert_eq!(first.parent_ids, vec!["p".repeat(40), "q".repeat(40)]);
    assert_eq!(first.tree_id, "d".repeat(40));
    assert_eq!(first.author.name, "Ada Lovelace");
    assert_eq!(first.author.email, "ada@example.test");
    assert_eq!(first.author.timestamp, Some(1_700_000_000));
    assert_eq!(first.author.utc_offset_seconds, 3600);
    assert_eq!(first.committer.name, "Grace Hopper");
    assert_eq!(first.committer.timestamp, None);
    assert_eq!(first.committer.utc_offset_seconds, -1800);
    assert_eq!(first.summary, "Add feature");
    assert_eq!(first.body, "Body text");
    let second = &commits.commits[1];
    assert_eq!(second.id, "e".repeat(40));
    assert!(second.parent_ids.is_empty());
    assert_eq!(second.author.name, "");
    assert_eq!(second.committer.email, "");

    backend
        .list_commits("repo-acme-widgets", "HEAD", 0, None, None)
        .await?;
    let calls = fake.calls();
    assert_eq!(
        calls[1],
        RecordedCall::ListCommits(api::ListCommitsRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            commit_id: None,
            limit: 0,
            page_token: String::new(),
            revision: Some(api::Revision {
                spec: "HEAD".to_string(),
            }),
            path: String::new(),
        })
    );
    Ok(())
}

#[tokio::test]
async fn enroute_backend_list_tree_sends_contract_request_and_maps_stream() -> Result<()> {
    let fake = RunningFake::start().await?;
    fake.responses
        .lock()
        .expect("responses lock")
        .list_tree_pages = vec![
        api::ListTreeResponse {
            entries: vec![
                api::TreeEntry {
                    path: "README.md".to_string(),
                    kind: api::ObjectKind::Blob as i32,
                    object_id: Some(ObjectId {
                        hex: "a".repeat(40),
                    }),
                    file_mode: api::FileMode::Regular as i32,
                    size: 12,
                },
                api::TreeEntry {
                    path: "src".to_string(),
                    kind: api::ObjectKind::Tree as i32,
                    object_id: Some(ObjectId {
                        hex: "b".repeat(40),
                    }),
                    file_mode: api::FileMode::Unspecified as i32,
                    size: 0,
                },
            ],
            truncated: false,
            next_page_token: "page-2".to_string(),
            resolved: None,
        },
        api::ListTreeResponse {
            entries: vec![
                api::TreeEntry {
                    path: "src/link".to_string(),
                    kind: api::ObjectKind::Blob as i32,
                    object_id: None,
                    file_mode: api::FileMode::Symlink as i32,
                    size: 3,
                },
                api::TreeEntry {
                    path: "src/run".to_string(),
                    kind: api::ObjectKind::Blob as i32,
                    object_id: Some(ObjectId {
                        hex: "c".repeat(40),
                    }),
                    file_mode: api::FileMode::Executable as i32,
                    size: 7,
                },
                api::TreeEntry {
                    path: "src/unknown".to_string(),
                    kind: 99,
                    object_id: None,
                    file_mode: 99,
                    size: 0,
                },
            ],
            truncated: true,
            next_page_token: String::new(),
            resolved: None,
        },
    ];
    let backend = backend(&fake)?;
    let tree = backend
        .list_tree("repo-acme-widgets", "main", "src", Some(2))
        .await?;
    assert_eq!(
        fake.calls(),
        vec![RecordedCall::ListTree(api::ListTreeRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            object_id: None,
            path: "src".to_string(),
            depth: 2,
            submodules: false,
            limit: 0,
            page_token: String::new(),
            revision: Some(api::Revision {
                spec: "main".to_string(),
            }),
        })]
    );
    assert_eq!(
        fake.paths(),
        vec!["/enroute.api.v1alpha1.ObjectService/ListTree"]
    );
    assert!(tree.truncated);
    assert_eq!(tree.next_page_token, "");
    let a = "a".repeat(40);
    let b = "b".repeat(40);
    let c = "c".repeat(40);
    let modes: Vec<(&str, &str, &str)> = tree
        .entries
        .iter()
        .map(|entry| {
            (
                entry.kind.as_str(),
                entry.file_mode.as_str(),
                entry.object_id.as_str(),
            )
        })
        .collect();
    assert_eq!(
        modes,
        vec![
            ("blob", "regular", a.as_str()),
            ("tree", "unspecified", b.as_str()),
            ("blob", "symlink", ""),
            ("blob", "executable", c.as_str()),
            ("unknown", "unspecified", ""),
        ]
    );
    assert_eq!(tree.entries[0].size, 12);

    backend
        .list_tree("repo-acme-widgets", "HEAD", "", None)
        .await?;
    let calls = fake.calls();
    assert_eq!(
        calls[1],
        RecordedCall::ListTree(api::ListTreeRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            object_id: None,
            path: String::new(),
            depth: 1,
            submodules: false,
            limit: 0,
            page_token: String::new(),
            revision: Some(api::Revision {
                spec: "HEAD".to_string(),
            }),
        })
    );
    Ok(())
}

#[tokio::test]
async fn enroute_backend_get_object_streams_blob_and_enforces_size_limit() -> Result<()> {
    let fake = RunningFake::start().await?;
    fake.responses.lock().expect("responses lock").object_pages = vec![
        api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Header(api::ObjectHeader {
                kind: api::ObjectKind::Blob as i32,
                size: 5,
                resolved: Some(api::ResolvedRevision {
                    object_id: Some(ObjectId {
                        hex: "a".repeat(40),
                    }),
                    refname: "refs/heads/main".to_string(),
                }),
            })),
        },
        api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Data(b"he".to_vec())),
        },
        api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Data(b"llo".to_vec())),
        },
    ];
    let backend = backend(&fake)?;
    let blob = backend
        .get_blob("repo-acme-widgets", "main:README.md")
        .await?;
    assert_eq!(blob.kind, "blob");
    assert_eq!(blob.size, 5);
    assert_eq!(blob.bytes, b"hello");
    assert_eq!(
        fake.calls(),
        vec![RecordedCall::GetObject(api::GetObjectRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            object_id: None,
            revision: Some(api::Revision {
                spec: "main:README.md".to_string(),
            }),
        })]
    );
    assert_eq!(
        fake.paths(),
        vec!["/enroute.api.v1alpha1.ObjectService/GetObject"]
    );

    let max = 8 * 1024 * 1024;
    fake.responses.lock().expect("responses lock").object_pages = vec![api::GetObjectResponse {
        chunk: Some(api::get_object_response::Chunk::Header(api::ObjectHeader {
            kind: api::ObjectKind::Blob as i32,
            size: max + 1,
            resolved: None,
        })),
    }];
    let error = backend
        .get_blob("repo-acme-widgets", "main:huge")
        .await
        .expect_err("an oversized object header is refused");
    assert!(matches!(error, BackendError::TooLarge(size) if size == max + 1));

    let chunk = 3 * 1024 * 1024usize;
    fake.responses.lock().expect("responses lock").object_pages = vec![
        api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Header(api::ObjectHeader {
                kind: api::ObjectKind::Blob as i32,
                size: 1,
                resolved: None,
            })),
        },
        api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Data(vec![0u8; chunk])),
        },
        api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Data(vec![0u8; chunk])),
        },
        api::GetObjectResponse {
            chunk: Some(api::get_object_response::Chunk::Data(vec![0u8; chunk])),
        },
    ];
    let error = backend
        .get_blob("repo-acme-widgets", "main:lying")
        .await
        .expect_err("chunks over the byte cap are refused");
    assert!(matches!(error, BackendError::TooLarge(size) if size == max));
    Ok(())
}

#[tokio::test]
async fn enroute_backend_diff_commit_sends_contract_request_and_maps_changes() -> Result<()> {
    let fake = RunningFake::start().await?;
    fake.responses.lock().expect("responses lock").diff_pages = vec![
        api::DiffCommitResponse {
            changes: vec![api::FileChange {
                path: "src/new.rs".to_string(),
                old_object_id: Some(ObjectId {
                    hex: "a".repeat(40),
                }),
                new_object_id: Some(ObjectId {
                    hex: "b".repeat(40),
                }),
                old_kind: api::ObjectKind::Blob as i32,
                new_kind: api::ObjectKind::Blob as i32,
                old_mode: api::FileMode::Regular as i32,
                new_mode: api::FileMode::Executable as i32,
                old_size: Some(10),
                new_size: Some(20),
                old_path: "src/old.rs".to_string(),
                similarity_percent: 87,
            }],
            truncated: true,
            resolved: None,
            base_resolved: None,
            renames_incomplete: false,
        },
        api::DiffCommitResponse {
            changes: vec![api::FileChange {
                path: "sub".to_string(),
                old_object_id: None,
                new_object_id: Some(ObjectId {
                    hex: "c".repeat(40),
                }),
                old_kind: api::ObjectKind::Unspecified as i32,
                new_kind: api::ObjectKind::Commit as i32,
                old_mode: api::FileMode::Unspecified as i32,
                new_mode: api::FileMode::Unspecified as i32,
                old_size: None,
                new_size: None,
                old_path: String::new(),
                similarity_percent: 0,
            }],
            truncated: false,
            resolved: None,
            base_resolved: None,
            renames_incomplete: false,
        },
    ];
    let backend = backend(&fake)?;
    let diff = backend.diff_commit("repo-acme-widgets", "HEAD~1").await?;
    assert_eq!(
        fake.calls(),
        vec![RecordedCall::DiffCommit(api::DiffCommitRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            commit_id: None,
            base_commit_id: None,
            revision: Some(api::Revision {
                spec: "HEAD~1".to_string(),
            }),
            base_revision: None,
            paths: Vec::new(),
            renames: None,
        })]
    );
    assert_eq!(
        fake.paths(),
        vec!["/enroute.api.v1alpha1.ObjectService/DiffCommit"]
    );
    assert!(diff.truncated);
    assert_eq!(diff.changes.len(), 2);
    let change = &diff.changes[0];
    assert_eq!(change.path, "src/new.rs");
    assert_eq!(change.old_path, "src/old.rs");
    assert_eq!(
        change.old_object_id.as_deref(),
        Some("a".repeat(40).as_str())
    );
    assert_eq!(
        change.new_object_id.as_deref(),
        Some("b".repeat(40).as_str())
    );
    assert_eq!(change.old_kind, "blob");
    assert_eq!(change.new_kind, "blob");
    assert_eq!(change.old_mode, "regular");
    assert_eq!(change.new_mode, "executable");
    assert_eq!(change.old_size, Some(10));
    assert_eq!(change.new_size, Some(20));
    assert_eq!(change.similarity_percent, 87);
    let added = &diff.changes[1];
    assert_eq!(added.old_kind, "unknown");
    assert_eq!(added.new_kind, "commit");
    assert_eq!(added.old_mode, "unspecified");
    assert_eq!(added.old_size, None);
    assert_eq!(added.new_size, None);
    Ok(())
}

#[tokio::test]
async fn enroute_backend_create_commit_sends_author_committer_and_changes() -> Result<()> {
    let fake = RunningFake::start().await?;
    let commit = "c".repeat(40);
    let tree = "d".repeat(40);
    let parent = "e".repeat(40);
    fake.responses.lock().expect("responses lock").create_commit = api::CreateCommitResponse {
        commit_id: Some(ObjectId {
            hex: commit.clone(),
        }),
        tree_id: Some(ObjectId { hex: tree }),
        parent_commit_id: Some(ObjectId {
            hex: parent.clone(),
        }),
    };
    let backend = backend(&fake)?;
    let author = CommitIdentity {
        name: "Ada Lovelace".to_string(),
        email: "ada@example.test".to_string(),
    };
    let old = "a".repeat(40);
    let created = backend
        .create_commit(
            "repo-acme-widgets",
            "refs/heads/main",
            Some(ExpectedOld::Commit(old.clone())),
            "Update config",
            &author,
            vec![
                FileChange::Put {
                    path: "grit.toml".to_string(),
                    content: b"title = \"grit\"\n".to_vec(),
                    mode: FileMode::Regular,
                },
                FileChange::Delete {
                    path: "old.toml".to_string(),
                },
            ],
        )
        .await?;
    assert_eq!(created.commit_id, commit);
    assert_eq!(created.parent_id, Some(parent));
    let expected_identity = api::Identity {
        name: "Ada Lovelace".to_string(),
        email: "ada@example.test".to_string(),
        timestamp: None,
        utc_offset_seconds: 0,
    };
    assert_eq!(
        fake.calls(),
        vec![RecordedCall::CreateCommit(api::CreateCommitRequest {
            repo: Some(RepoKey {
                key: "repo-acme-widgets".to_string(),
            }),
            branch: "refs/heads/main".to_string(),
            expected_old_commit: Some(api::ExpectedOldCommit {
                expectation: Some(api::expected_old_commit::Expectation::CommitId(ObjectId {
                    hex: old
                },)),
            }),
            message: "Update config".to_string(),
            author: Some(expected_identity.clone()),
            committer: Some(expected_identity),
            changes: vec![
                api::PathChange {
                    path: "grit.toml".to_string(),
                    change: Some(api::path_change::Change::Put(api::PutFile {
                        content: b"title = \"grit\"\n".to_vec(),
                        mode: api::FileMode::Regular as i32,
                    })),
                },
                api::PathChange {
                    path: "old.toml".to_string(),
                    change: Some(api::path_change::Change::Delete(api::DeleteFile {})),
                },
            ],
        })]
    );
    assert_eq!(
        fake.paths(),
        vec!["/enroute.api.v1alpha1.CommitService/CreateCommit"]
    );

    fake.responses.lock().expect("responses lock").create_commit = api::CreateCommitResponse {
        commit_id: Some(ObjectId {
            hex: "f".repeat(40),
        }),
        tree_id: None,
        parent_commit_id: None,
    };
    backend
        .create_commit(
            "repo-acme-widgets",
            "refs/heads/new",
            Some(ExpectedOld::Absent),
            "Start branch",
            &author,
            vec![FileChange::Put {
                path: "README.md".to_string(),
                content: b"hello\n".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    backend
        .create_commit(
            "repo-acme-widgets",
            "refs/heads/new",
            None,
            "No check",
            &author,
            vec![FileChange::Delete {
                path: "README.md".to_string(),
            }],
        )
        .await?;
    let calls = fake.calls();
    let Some(RecordedCall::CreateCommit(absent)) = calls.get(1) else {
        return Err(anyhow!("second call was not CreateCommit"));
    };
    assert_eq!(
        absent.expected_old_commit,
        Some(api::ExpectedOldCommit {
            expectation: Some(api::expected_old_commit::Expectation::Absent(
                api::expected_old_commit::Absent {}
            )),
        })
    );
    assert_eq!(absent.author, absent.committer);
    let Some(RecordedCall::CreateCommit(unchecked)) = calls.get(2) else {
        return Err(anyhow!("third call was not CreateCommit"));
    };
    assert_eq!(unchecked.expected_old_commit, None);
    Ok(())
}

#[tokio::test]
async fn enroute_backend_maps_grpc_status_to_backend_error() -> Result<()> {
    let fake = RunningFake::start().await?;
    fake.set_error(
        tonic::Code::FailedPrecondition,
        "refs/heads/main is at deadbeef",
    );
    let backend = backend(&fake)?;
    let error = backend
        .create_commit(
            "repo-acme-widgets",
            "refs/heads/main",
            Some(ExpectedOld::Commit("a".repeat(40))),
            "Update",
            &CommitIdentity {
                name: "Ada".to_string(),
                email: "ada@example.test".to_string(),
            },
            vec![FileChange::Delete {
                path: "README.md".to_string(),
            }],
        )
        .await
        .expect_err("the backend surfaces the gRPC failure");
    match error {
        BackendError::Rpc(message) => {
            assert_eq!(
                message,
                "FailedPrecondition: refs/heads/main is at deadbeef"
            );
        }
        other => return Err(anyhow!("unexpected backend error: {other:?}")),
    }
    Ok(())
}

#[tokio::test]
async fn unused_enroute_rpcs_remain_present_with_golden_paths() -> Result<()> {
    let fake = RunningFake::start().await?;
    let repo_key = RepoKey {
        key: "acme/widgets".to_string(),
    };
    let a = ObjectId {
        hex: "a".repeat(40),
    };
    let b = ObjectId {
        hex: "b".repeat(40),
    };
    {
        let mut responses = fake.responses.lock().expect("responses lock");
        responses.repository = api::Repository {
            repo: Some(repo_key.clone()),
            default_branch: "refs/heads/trunk".to_string(),
            last_push: Some(prost_types::Timestamp {
                seconds: 1_700_000_000,
                nanos: 0,
            }),
            object_format: api::ObjectFormat::Sha1 as i32,
        };
        responses.list_repositories = api::ListRepositoriesResponse {
            repositories: vec![responses.repository.clone()],
            next_page_token: "next-key".to_string(),
        };
        responses.is_ancestor = true;
        responses.stat_objects = api::StatObjectsResponse {
            objects: vec![
                api::StatObject {
                    kind: api::ObjectKind::Blob as i32,
                    size: 42,
                },
                api::StatObject {
                    kind: api::ObjectKind::Unspecified as i32,
                    size: 0,
                },
            ],
        };
        responses.merge_bases = api::FindMergeBasesResponse {
            base_commit_ids: vec![a.clone()],
            exhausted: true,
            resolved_a: Some(api::ResolvedRevision {
                object_id: Some(a.clone()),
                refname: "refs/heads/main".to_string(),
            }),
            resolved_b: Some(api::ResolvedRevision {
                object_id: Some(b.clone()),
                refname: "refs/heads/feature".to_string(),
            }),
        };
    }
    let channel = lazy_channel(&fake)?;
    let mut repositories =
        api::repository_service_client::RepositoryServiceClient::new(channel.clone());
    let got = repositories
        .get_repository(api::GetRepositoryRequest {
            repo: Some(repo_key.clone()),
        })
        .await?
        .into_inner();
    assert_eq!(
        got.repository
            .as_ref()
            .map(|repository| repository.default_branch.as_str()),
        Some("refs/heads/trunk")
    );
    let listed = repositories
        .list_repositories(api::ListRepositoriesRequest {
            limit: 10,
            page_token: "cursor".to_string(),
            prefix: "acme/".to_string(),
        })
        .await?
        .into_inner();
    assert_eq!(listed.repositories.len(), 1);
    assert_eq!(listed.next_page_token, "next-key");

    let mut refs = api::ref_service_client::RefServiceClient::new(channel.clone());
    let ancestor = refs
        .is_ancestor(api::IsAncestorRequest {
            repo: Some(repo_key.clone()),
            ancestor_commit_id: Some(a.clone()),
            descendant_commit_id: Some(b.clone()),
        })
        .await?
        .into_inner();
    assert!(ancestor.is_ancestor);

    let mut objects = api::object_service_client::ObjectServiceClient::new(channel);
    let stats = objects
        .stat_objects(api::StatObjectsRequest {
            repo: Some(repo_key.clone()),
            object_ids: vec![a.clone(), b.clone()],
        })
        .await?
        .into_inner();
    assert_eq!(stats.objects.len(), 2);
    assert_eq!(stats.objects[0].size, 42);
    assert_eq!(stats.objects[1].kind, api::ObjectKind::Unspecified as i32);
    let bases = objects
        .find_merge_bases(api::FindMergeBasesRequest {
            repo: Some(repo_key.clone()),
            commit_id_a: Some(a.clone()),
            commit_id_b: Some(b.clone()),
            revision_a: None,
            revision_b: None,
        })
        .await?
        .into_inner();
    assert!(bases.exhausted);
    assert_eq!(bases.base_commit_ids, vec![a.clone()]);
    assert_eq!(
        bases.resolved_a.as_ref().map(|r| r.refname.as_str()),
        Some("refs/heads/main")
    );
    assert_eq!(
        bases.resolved_b.as_ref().map(|r| r.refname.as_str()),
        Some("refs/heads/feature")
    );

    assert_eq!(
        fake.calls(),
        vec![
            RecordedCall::GetRepository(api::GetRepositoryRequest {
                repo: Some(repo_key.clone()),
            }),
            RecordedCall::ListRepositories(api::ListRepositoriesRequest {
                limit: 10,
                page_token: "cursor".to_string(),
                prefix: "acme/".to_string(),
            }),
            RecordedCall::IsAncestor(api::IsAncestorRequest {
                repo: Some(repo_key.clone()),
                ancestor_commit_id: Some(a.clone()),
                descendant_commit_id: Some(b.clone()),
            }),
            RecordedCall::StatObjects(api::StatObjectsRequest {
                repo: Some(repo_key.clone()),
                object_ids: vec![a.clone(), b.clone()],
            }),
            RecordedCall::FindMergeBases(api::FindMergeBasesRequest {
                repo: Some(repo_key),
                commit_id_a: Some(a),
                commit_id_b: Some(b),
                revision_a: None,
                revision_b: None,
            }),
        ]
    );
    assert_eq!(
        fake.paths(),
        vec![
            "/enroute.api.v1alpha1.RepositoryService/GetRepository",
            "/enroute.api.v1alpha1.RepositoryService/ListRepositories",
            "/enroute.api.v1alpha1.RefService/IsAncestor",
            "/enroute.api.v1alpha1.ObjectService/StatObjects",
            "/enroute.api.v1alpha1.ObjectService/FindMergeBases",
        ]
    );
    Ok(())
}

// ── Enroute configuration assumptions ─────────────────────────────────────

fn config_section<'a>(text: &'a str, section: &str) -> Option<&'a str> {
    let header = format!("[{section}]");
    let mut started = false;
    let mut start_offset = 0usize;
    let mut end_offset = text.len();
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if !started {
            if trimmed == header {
                started = true;
                start_offset = offset + line.len();
            }
        } else if trimmed.starts_with('[') && trimmed.ends_with(']') {
            end_offset = offset;
            break;
        }
        offset += line.len();
    }
    if !started {
        return None;
    }
    Some(&text[start_offset..end_offset])
}

fn config_value<'a>(section: &'a str, key: &str) -> Option<&'a str> {
    section.lines().find_map(|line| {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }
        let (name, value) = line.split_once('=')?;
        (name.trim() == key).then(|| value.trim())
    })
}

fn toml_string_array(value: &str) -> Vec<String> {
    let value = value.trim();
    let inner = value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .expect("TOML array");
    if inner.trim().is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(|item| {
            item.trim()
                .strip_prefix('"')
                .and_then(|item| item.strip_suffix('"'))
                .expect("quoted TOML array item")
                .to_string()
        })
        .collect()
}

#[test]
fn deployed_enroute_config_enables_all_hooks_in_objects_mode() {
    let configs = [
        (
            "Helm chart Enroute ConfigMap",
            include_str!("../../../charts/grit/templates/configmap-enroute.yaml"),
        ),
        (
            "local development Enroute config",
            include_str!("../../../scripts/dev-local.sh"),
        ),
        (
            "local end-to-end Enroute config",
            include_str!("../../../scripts/e2e-local.sh"),
        ),
    ];
    let expected_hooks = BTreeSet::from([
        "authorize".to_string(),
        "visible_refs".to_string(),
        "pre_receive".to_string(),
        "post_receive".to_string(),
    ]);
    for (label, config) in configs {
        let hooks = config_section(config, "hooks")
            .unwrap_or_else(|| panic!("{label} has no [hooks] section"));
        let enabled = config_value(hooks, "enabled")
            .unwrap_or_else(|| panic!("{label} has no hooks.enabled"));
        let enabled: BTreeSet<String> = toml_string_array(enabled).into_iter().collect();
        assert_eq!(enabled, expected_hooks, "{label} hooks.enabled");
        assert_eq!(
            config_value(hooks, "pre_receive_mode"),
            Some("\"objects\""),
            "{label} hooks.pre_receive_mode"
        );
        let endpoint = config_value(hooks, "endpoint_url")
            .unwrap_or_else(|| panic!("{label} has no hooks.endpoint_url"));
        assert!(
            endpoint.contains("/api/enroute/hooks") || endpoint.contains("hookEndpointUrl"),
            "{label} hooks.endpoint_url uses the hook route: {endpoint}"
        );
        let signing_key = config_value(hooks, "signing_key")
            .unwrap_or_else(|| panic!("{label} has no hooks.signing_key"));
        assert!(
            signing_key.contains("ENROUTE_HOOK_SIGNING_KEY"),
            "{label} hooks.signing_key reads the Enroute signing key: {signing_key}"
        );
        let git =
            config_section(config, "git").unwrap_or_else(|| panic!("{label} has no [git] section"));
        assert_eq!(
            config_value(git, "create_on_push"),
            Some("false"),
            "{label} git.create_on_push"
        );
    }
    let helpers = include_str!("../../../charts/grit/templates/_helpers.tpl");
    assert!(helpers.contains("/api/enroute/hooks"));
}
