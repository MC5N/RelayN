//! Runtime lifecycle for the rule router and the desktop tunnel.
use std::{future::Future, io, time::Duration};

pub fn run<E: From<io::Error>>(job: impl Future<Output = Result<(), E>>) -> Result<(), E> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(job);
    // The job has already dropped its route guard. OS lookups dispatched via
    // spawn_blocking can outlive cancelled futures and cannot be interrupted.
    runtime.shutdown_timeout(Duration::from_millis(500));
    result
}

#[cfg(test)]
#[test]
fn shutdown_does_not_wait_for_an_abandoned_system_lookup() {
    use std::sync::mpsc;
    let (release, gate) = mpsc::channel::<()>();
    let (ready, entered) = mpsc::channel();
    let (exited, result) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let outcome = run(async move {
            let (started, wait) = tokio::sync::oneshot::channel();
            let lookup = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = gate.recv_timeout(Duration::from_secs(5));
            });
            wait.await.unwrap();
            lookup.abort();
            ready.send(()).unwrap();
            Ok::<_, io::Error>(())
        });
        exited.send(outcome).unwrap();
    });
    entered.recv_timeout(Duration::from_secs(5)).unwrap();
    let stopped = result.recv_timeout(Duration::from_secs(2));
    drop(release);
    worker.join().unwrap();
    stopped.unwrap().unwrap();
}
