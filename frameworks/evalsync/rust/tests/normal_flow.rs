use std::{process::{Command, Child}, thread, time::Duration};

use evalsync::{init, ready, measure_start, measure_end, wait_for_start, wait_for_end};

fn launch_python_manager(experiment_id: &str, num_workers: usize, duration: usize, verbose: bool) -> Child {
    let num_workers_str = num_workers.to_string();
    let duration_str = duration.to_string();
    let mut cmd = Command::new("python3");
    cmd.args([
        "-m", "evalsync.cli", "server",
        "--experiment-id", experiment_id,
        "--num-workers", &num_workers_str,
        "--duration", &duration_str,
    ]);
    if verbose {
        cmd.arg("--verbose");
    }
    cmd.current_dir("../python")
        .env("PYTHONPATH", "src")
        .spawn()
        .expect("Failed to launch Python manager")
}

#[test]
fn normal_flow() {
    let experiment_id = "testrustintegration";
    let client_id = "client";
    let verbose = true;
    let num_workers = 1;
    let duration = 10;

    let mut manager = launch_python_manager(experiment_id, num_workers, duration, verbose);

    thread::sleep(Duration::from_secs(1));

    assert!(init(experiment_id, client_id, verbose).is_ok());
    assert!(ready().is_ok());
    assert!(wait_for_start().is_ok());
    assert!(measure_start().is_ok());
    assert!(measure_end().is_ok());
    assert!(wait_for_end().is_ok());

    let _ = manager.kill();
    let _ = manager.wait();
}
