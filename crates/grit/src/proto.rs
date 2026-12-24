pub mod enroute {
    pub mod common {
        pub mod v1alpha1 {
            tonic::include_proto!("enroute.common.v1alpha1");
        }
    }

    pub mod api {
        pub mod v1alpha1 {
            tonic::include_proto!("enroute.api.v1alpha1");
        }
    }

    pub mod hook {
        pub mod v1alpha1 {
            tonic::include_proto!("enroute.hook.v1alpha1");
        }
    }
}
