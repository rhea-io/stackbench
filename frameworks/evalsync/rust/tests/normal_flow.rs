use std::{process::{Command, Child}, thread, time::Duration};

// Import the public API from the crate
use evalsync::{init, ready, wait_for_start, wait_for_stop};

fn launch_python_manager(experiment_id: &str, num_workers: usize, duration: usize, verbose: bool) -> Child {
    let verbose_flag = if verbose { "--verbose" } else { "" };
    Command::new("python3")
        .args([
            "-m", "evalsync.cli", "server",
            "--experiment-id", experiment_id,
            "--num-workers", &num_workers.to_string(),
            "--duration", &duration.to_string(),
            verbose_flag,
        ])
        .current_dir("../python")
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

    // Launch the Python manager as a subprocess
    let mut manager = launch_python_manager(experiment_id, num_workers, duration, verbose);

    // Give the manager a moment to start up and bind sockets
    thread::sleep(Duration::from_secs(1));

    // Run the Rust worker logic
    assert!(init(experiment_id, client_id, verbose).is_ok());
    assert!(ready().is_ok());
    assert!(wait_for_start().is_ok());
    assert!(wait_for_stop().is_ok());

    // Clean up the manager process
    let _ = manager.kill();
    let _ = manager.wait();
} 