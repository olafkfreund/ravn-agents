//! Live check of the #247 Deployment capabilities against a throwaway cluster,
//! run as the executor's ServiceAccount (plan/2026-12-25-247-k8s-rollback.md,
//! `## Tests`). Expects `ravn-test/web` stuck past its progress deadline after
//! an image change from `nginx:1.27-alpine`.

use std::time::{Duration, Instant};

use k8s_openapi::api::apps::v1::Deployment;
use kube::{Api, Client};
use ravn_actuator::CapabilityExecutor;
use ravn_core::Capability;
use ravn_k8s::executor::KubeExecutor;

const NS: &str = "ravn-test";
const DEP: &str = "web";

fn scale(replicas: u32) -> Capability {
    Capability::ScaleDeployment {
        namespace: NS.into(),
        deployment: DEP.into(),
        replicas,
    }
}

async fn state(exec: &KubeExecutor) -> String {
    let check = Capability::DeploymentState {
        namespace: NS.into(),
        deployment: DEP.into(),
    };
    exec.run(&check).await.expect("deployment_state").unwrap()
}

async fn wait_available(exec: &KubeExecutor) {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let s = state(exec).await;
        if s == "Available" {
            return;
        }
        assert!(Instant::now() < deadline, "still {s} after 120 s");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
#[ignore = "needs a live cluster; see the plan's ## Tests"]
async fn rollout_undo_and_scale_up_live() {
    let client = Client::try_default().await.expect("kubeconfig");
    let exec = KubeExecutor::new(client.clone());
    let deployments: Api<Deployment> = Api::namespaced(client, NS);

    assert_eq!(state(&exec).await, "ProgressDeadlineExceeded");

    let undo = Capability::RolloutUndo {
        namespace: NS.into(),
        deployment: DEP.into(),
    };
    exec.run(&undo).await.expect("rollout_undo");
    wait_available(&exec).await;
    let d = deployments.get(DEP).await.unwrap();
    let image = d.spec.unwrap().template.spec.unwrap().containers[0]
        .image
        .clone();
    assert_eq!(image.as_deref(), Some("nginx:1.27-alpine"));

    exec.run(&scale(2)).await.expect("scale up");
    wait_available(&exec).await;
    let ready = deployments.get(DEP).await.unwrap().status.unwrap();
    assert_eq!(ready.ready_replicas, Some(2));

    let err = exec.run(&scale(1)).await.unwrap_err();
    assert!(err.0.contains("refusing to scale"), "{err}");

    // The executor reaches this through `handle_command` step 2.
    assert!(scale(21).check_bounds().is_err());
}
