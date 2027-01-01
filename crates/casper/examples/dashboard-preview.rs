//! Local visual test fixture. No providers, Slack, or commands are invoked.
use casper::{collect::Sample, config::Config, dashboard, store::Store};
use rusqlite::{Connection, params};
use serde_json::json;
use std::{collections::BTreeMap, path::PathBuf, thread, time::Duration};

fn sample(at: i64, cpu: f64, memory: f64, disk: f64) -> Sample {
    Sample {
        timestamp: at,
        metrics: BTreeMap::from([
            ("cpu".into(), cpu),
            ("memory".into(), memory),
            ("disk".into(), disk),
            ("inodes".into(), 12.0),
        ]),
        capacity: casper::collect::Capacity::default(),
        warnings: vec![],
        services: None,
        boot_id: None,
        network: None,
        containers: None,
        dependencies: None,
    }
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let path =
        PathBuf::from(args.next().ok_or_else(|| {
            anyhow::anyhow!("usage: dashboard-preview /absolute/empty/state [port]")
        })?);
    anyhow::ensure!(
        path.is_absolute() && !path.exists(),
        "use a new absolute state path"
    );
    let port = args.next().unwrap_or_else(|| "7677".into());
    let mut config = Config::default();
    config.storage.path = path.clone();
    config.dashboard.enabled = true;
    config.dashboard.listen = format!("127.0.0.1:{port}");
    config.services.enabled = false;
    config.journal.enabled = false;
    config.network.enabled = false;
    let mut store = Store::open(&path)?;
    store.save_inventory(
        &casper::collect::Inventory {
            hostname: "casper-preview".into(),
            os: Default::default(),
            architecture: "synthetic".into(),
            logical_cpus: 4,
            memory_bytes: Some(8 * 1024 * 1024 * 1024),
            processes: vec![],
            processes_truncated: false,
            scope: "synthetic preview only".into(),
            services: None,
            network: None,
            containers: None,
        },
        chrono::Utc::now().timestamp(),
    )?;
    let now = chrono::Utc::now().timestamp();
    for offset in (0..2880).rev() {
        let age = offset * 30;
        let memory = if (7200..10800).contains(&age) || age < 3600 {
            95.0
        } else {
            43.0
        };
        let disk = if (19800..21600).contains(&age) {
            92.0
        } else {
            34.0
        };
        store.record(
            &sample(
                now - age,
                12.0 + ((offset as f64) / 15.0).sin() * 6.0,
                memory,
                disk,
            ),
            &config,
        )?;
    }
    let incident = store
        .incidents(None)?
        .into_iter()
        .find(|i| i.metric == "memory")
        .unwrap();
    let conn = Connection::open(path.join("casper.db"))?;
    let diagnosis = json!({
        "summary":"The worker's resident memory grew steadily after the last deployment.",
        "facts":[{"statement":"Memory rose above 90% for consecutive observations.","evidence":["ev-1"]}],
        "hypotheses":[{"statement":"The worker is retaining objects between jobs.","confidence":"medium","evidence":["ev-1"]}],
        "uncertainty":["A heap profile is needed to confirm which objects are retained."],
        "recommendations":["Capture a heap profile, then restart the worker with explicit approval if operationally appropriate."]
    });
    for (age, event, details) in [
        (
            10730,
            "investigation.queued",
            json!({"investigation_id":"inv_preview"}),
        ),
        (
            10700,
            "investigation.started",
            json!({"investigation_id":"inv_preview","attempt":1}),
        ),
        (
            10600,
            "investigation.completed",
            json!({"investigation_id":"inv_preview","diagnosis":diagnosis}),
        ),
        (
            7400,
            "shell.requested",
            json!({"id":"req_preview","command":"systemctl restart worker.service","requested_by":"operator"}),
        ),
        (
            7350,
            "shell.approved",
            json!({"id":"req_preview","command":"systemctl restart worker.service","decided_by":"operator"}),
        ),
        (
            7320,
            "shell.started",
            json!({"id":"req_preview","command":"systemctl restart worker.service"}),
        ),
        (
            7300,
            "shell.completed",
            json!({"id":"req_preview","command":"systemctl restart worker.service","exit_code":0}),
        ),
        (
            3530,
            "investigation.queued",
            json!({"investigation_id":"inv_preview_retry"}),
        ),
        (
            3500,
            "investigation.started",
            json!({"investigation_id":"inv_preview_retry","attempt":1}),
        ),
    ] {
        conn.execute(
            "INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,?2,?3,?4)",
            params![now - age, event, incident.id, details.to_string()],
        )?;
    }
    let _worker = dashboard::Worker::start(&config)
        .ok_or_else(|| anyhow::anyhow!("dashboard cannot bind"))?;
    println!("Synthetic preview only: http://{}", config.dashboard.listen);
    loop {
        thread::sleep(Duration::from_secs(30));
        store.record(
            &sample(chrono::Utc::now().timestamp(), 12.0, 95.0, 34.0),
            &config,
        )?;
    }
}
