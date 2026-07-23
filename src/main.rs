//! CLI dispatch for agent-shieldr.

use agent_shieldr::audit;
use agent_shieldr::broker;
use agent_shieldr::config::{
    self, default_audit_path, BrokerAction, BrokerArgs, CheckArgs, Cli, Command, InitArgs, LogArgs,
    RunArgs,
};
use agent_shieldr::pg::{masking, proxy};
use anyhow::{Context, Result};
use clap::Parser;

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("agent_shieldr=info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Some(Command::Run(args)) => run(args),
        Some(Command::Log(args)) => log(args),
        Some(Command::Check(args)) => check(args),
        Some(Command::Init(args)) => init(args),
        Some(Command::Broker(args)) => broker_cmd(args),
        None => run(cli.run),
    }
}

#[tokio::main]
async fn run(args: RunArgs) -> Result<()> {
    let settings = config::resolve(&args)?;
    let audit = audit::spawn_writer(&settings.audit_path).await?;
    // Retained across the proxy's lifetime so the audit log can be drained on
    // shutdown even though `audit` itself is moved into the proxy.
    let audit_drain = audit.clone();
    let listen = settings.listen;
    let dbname = settings.upstream.database.clone();
    let scheme = match settings.engine {
        config::Engine::Postgres => "postgres",
        config::Engine::MySql => "mysql",
        config::Engine::MongoDb => "mongodb",
        config::Engine::Redis => "redis",
    };

    print_banner(&settings);

    // Shared shutdown: one OS-signal watcher fans out to both services.
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = sd_tx.send(true);
    });
    let db_shutdown = {
        let mut rx = sd_rx.clone();
        async move {
            let _ = rx.wait_for(|v| *v).await;
        }
    };

    // Optionally co-launch the broker.
    let broker_task = if let Some(bf) = settings.broker_file.clone() {
        let bset = broker::config::resolve_broker(&bf, settings.allow_remote)?;
        let b = broker::Broker::bind(bset, audit.clone()).await?;
        let baddr = b.local_addr()?;
        print_broker_url(baddr);
        let mut rx = sd_rx.clone();
        let shutdown = async move {
            let _ = rx.wait_for(|v| *v).await;
        };
        Some(tokio::spawn(async move { b.run_until(shutdown).await }))
    } else {
        None
    };

    let result = match settings.engine {
        config::Engine::Postgres => {
            let proxy = proxy::Proxy::bind(settings, audit).await?;
            let addr = proxy.local_addr()?;
            print_agent_url(scheme, listen.ip(), addr.port(), &dbname);
            proxy.run_until(db_shutdown).await
        }
        config::Engine::MySql => {
            let proxy = agent_shieldr::mysql::proxy::Proxy::bind(settings, audit).await?;
            let addr = proxy.local_addr()?;
            print_agent_url(scheme, listen.ip(), addr.port(), &dbname);
            proxy.run_until(db_shutdown).await
        }
        config::Engine::MongoDb => {
            let proxy = agent_shieldr::mongo::proxy::Proxy::bind(settings, audit).await?;
            let addr = proxy.local_addr()?;
            print_agent_url(scheme, listen.ip(), addr.port(), &dbname);
            proxy.run_until(db_shutdown).await
        }
        config::Engine::Redis => {
            let proxy = agent_shieldr::redis::proxy::Proxy::bind(settings, audit).await?;
            let addr = proxy.local_addr()?;
            print_agent_url(scheme, listen.ip(), addr.port(), &dbname);
            proxy.run_until(db_shutdown).await
        }
    };

    // Wait for the co-launched broker's accept loop to observe the shared
    // shutdown and return before we drain. (In-flight streamed responses run
    // on detached per-connection tasks and are best-effort, the same as the DB
    // proxy's in-flight sessions.) Flush must be the LAST awaited step on every
    // exit path (DB-only and co-launch alike) or the audit tail can be lost.
    if let Some(t) = broker_task {
        let _ = t.await;
    }

    // Drain buffered audit events to disk before exiting, so a graceful
    // shutdown never loses the tail of the audit trail (DB proxy and broker).
    audit_drain.flush().await;

    result
}

fn print_broker_url(addr: std::net::SocketAddr) {
    println!("  broker: http://{addr}/<name>  (point each SDK's base URL here)");
}

fn print_agent_url(scheme: &str, ip: std::net::IpAddr, port: u16, db: &str) {
    println!("listening on {ip}:{port}");
    println!("\nhand your agent this connection string:\n");
    println!("  {scheme}://agent@{ip}:{port}/{db}\n");
}

/// Resolves on Ctrl-C (SIGINT) or, on Unix, SIGTERM — the signals a process
/// manager (systemd, Docker, k8s) uses to request a graceful stop.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

fn print_banner(settings: &config::Settings) {
    println!("agent-shieldr v{}", env!("CARGO_PKG_VERSION"));
    println!(
        "  upstream     {}:{}/{} (user {}, sslmode {:?})",
        settings.upstream.host,
        settings.upstream.port,
        settings.upstream.database,
        settings.upstream.user,
        settings.upstream.sslmode,
    );
    println!(
        "  policy       read-only (3 layers), row cap {}, timeout {:?}",
        settings.max_rows, settings.timeout
    );
    // Redis keys are a flat namespace, not schema.table, so the deny list is
    // labeled "deny-keys" there; every other engine keeps "deny-tables".
    let deny_label = if settings.engine == config::Engine::Redis {
        "deny-keys"
    } else {
        "deny-tables"
    };
    if settings.deny_tables.is_empty() {
        println!("  {deny_label:<12} (none)");
    } else {
        println!("  {deny_label:<12} {}", settings.deny_tables.join(", "));
    }
    // Redis masking rules live in `redis_masks` (its own key-glob/field rule
    // type); every other engine uses the shared `masks` (MaskRule).
    let mask_rules: Vec<String> = if settings.engine == config::Engine::Redis {
        settings.redis_masks.iter().map(|m| m.display()).collect()
    } else {
        settings.masks.iter().map(|m| m.display()).collect()
    };
    if mask_rules.is_empty() {
        println!("  masking      (none)");
    } else {
        println!("  masking      {}", mask_rules.join(", "));
    }
    println!(
        "  copy-to      {}",
        if settings.allow_copy_to {
            "allowed (capped)"
        } else {
            "blocked"
        }
    );
    println!("  audit        {}", settings.audit_path.display());
}

fn log(args: LogArgs) -> Result<()> {
    let path = args.file.unwrap_or_else(default_audit_path);
    audit::viewer::print_log(&path, args.tail)
}

#[tokio::main]
async fn check(args: CheckArgs) -> Result<()> {
    let url = config::interpolate_env(&args.upstream)?;
    let (engine, cfg) = config::parse_upstream_url(&url)?;

    match engine {
        config::Engine::MySql => {
            println!(
                "connecting to {}:{}/{} as {} ...",
                cfg.host, cfg.port, cfg.database, cfg.user
            );
            let info = agent_shieldr::mysql::proxy::preflight::snapshot(
                &cfg,
                std::time::Duration::from_secs(15),
                agent_shieldr::mysql::proxy::preflight::DEFAULT_PROBE_ITERATIONS,
            )
            .await
            .context("MySQL preflight failed")?;
            println!("✓ connected + authenticated");
            println!("✓ server {} ({})", info.version, info.flavor.as_str());
            println!("✓ session guards applied and verified (read-only + statement timeout)");
            println!("✓ session persistence probe passed (no multiplexing pooler detected)");
            println!("all checks passed");
            Ok(())
        }
        config::Engine::Postgres => {
            if let Some(reason) = proxy::preflight::known_transaction_pooler(&cfg) {
                println!("✗ transaction-mode pooling: {reason}");
                println!("  agent-shieldr's read-only guard cannot be enforced there.");
                println!("  Use session mode — for Supabase, port 5432 instead of 6543.");
                anyhow::bail!("transaction-mode pooling detected");
            }

            println!(
                "connecting to {}:{}/{} as {} ...",
                cfg.host, cfg.port, cfg.database, cfg.user
            );

            let mut upstream = proxy::upstream::connect(&cfg)
                .await
                .context("upstream connection failed")?;
            println!("✓ connected + authenticated");

            let version = upstream
                .simple_query("SELECT current_setting('server_version')")
                .await?;
            if let Some(v) = version
                .first()
                .and_then(|r| r.first())
                .and_then(|v| v.as_deref())
            {
                println!("✓ server version {v}");
            }

            upstream
                .apply_guards(std::time::Duration::from_secs(15))
                .await
                .context("guard SETs failed")?;
            println!("✓ session guards applied (default_transaction_read_only=on)");

            let rows = upstream
                .simple_query(masking::catalog::SNAPSHOT_SQL)
                .await
                .context("catalog snapshot failed")?;
            let tables: std::collections::HashSet<(String, String)> = rows
                .iter()
                .filter_map(|r| {
                    Some((
                        r.get(1)?.clone().unwrap_or_default(),
                        r.get(2)?.clone().unwrap_or_default(),
                    ))
                })
                .collect();
            let user_tables = tables
                .iter()
                .filter(|(s, _)| s != "pg_catalog" && s != "information_schema")
                .count();
            println!(
                "✓ catalog snapshot: {} columns across {} relations ({} user-schema)",
                rows.len(),
                tables.len(),
                user_tables
            );
            match proxy::preflight::probe(&cfg, proxy::preflight::DEFAULT_PROBE_ITERATIONS).await? {
                Some(reason) => {
                    println!("✗ transaction-mode pooling: {reason}");
                    println!("  Use a direct connection or session-mode pooling.");
                    anyhow::bail!("transaction-mode pooling detected");
                }
                None => println!("✓ no transaction pooling detected (best-effort probe)"),
            }
            println!("all checks passed");
            Ok(())
        }
        config::Engine::MongoDb => {
            println!(
                "connecting to {}:{}/{} as {} ...",
                cfg.host, cfg.port, cfg.database, cfg.user
            );
            let (snapshot, catalog) = agent_shieldr::mongo::proxy::preflight::snapshot(&cfg)
                .await
                .context("MongoDB preflight failed")?;
            println!("✓ connected + authenticated (SCRAM)");
            println!(
                "✓ server {} (wire version {})",
                snapshot.version, snapshot.max_wire
            );
            println!("✓ upstream user verified read-only (privilege allowlist)");
            if catalog.is_empty() {
                println!(
                    "⚠ view catalog: listCollections unavailable (degraded mode — field masking \
                     runs fail-closed by-name / over-masking; grant listCollections or start \
                     against a populated database for precise masking)"
                );
            } else {
                println!("✓ view catalog snapshotted");
            }
            println!("all checks passed");
            Ok(())
        }
        config::Engine::Redis => {
            println!(
                "connecting to {}:{}/db{} as {} ...",
                cfg.host, cfg.port, cfg.database, cfg.user
            );
            let snapshot = agent_shieldr::redis::proxy::preflight::snapshot(
                &cfg,
                std::time::Duration::from_secs(15),
            )
            .await
            .context("Redis preflight failed")?;
            println!("✓ connected + authenticated");
            println!(
                "✓ server {} (role {}, standalone)",
                snapshot.version, snapshot.role
            );
            println!(
                "✓ upstream user verified read-only (admin refused, write probes denied, read allowed)"
            );
            println!("all checks passed");
            Ok(())
        }
    }
}

fn init(args: InitArgs) -> Result<()> {
    if args.path.exists() {
        anyhow::bail!(
            "{} already exists, refusing to overwrite",
            args.path.display()
        );
    }
    std::fs::write(&args.path, config::INIT_TEMPLATE)
        .with_context(|| format!("writing {}", args.path.display()))?;
    println!("wrote {}", args.path.display());
    println!("edit the upstream URL, then: agent-shieldr run --profile prod");
    Ok(())
}

#[tokio::main]
async fn broker_cmd(args: BrokerArgs) -> Result<()> {
    match args.action {
        Some(BrokerAction::Add(a)) => return broker::manage::add(&a),
        Some(BrokerAction::List(a)) => return broker::manage::list(&a),
        Some(BrokerAction::Rm(a)) => return broker::manage::remove(&a),
        None => {}
    }
    // Run mode.
    let bf = config::load_broker_file(&args)?;
    let bset = broker::config::resolve_broker(&bf, args.allow_remote)?;
    let audit_path = args
        .audit
        .clone()
        .unwrap_or_else(config::default_audit_path);
    let audit = audit::spawn_writer(&audit_path).await?;
    let broker = broker::Broker::bind(bset, audit.clone()).await?;
    let addr = broker.local_addr()?;
    println!("agent-shieldr broker listening on http://{addr}");
    println!("  point each SDK base URL at http://{addr}/<name>");
    let result = broker.run_until(shutdown_signal()).await;
    audit.flush().await;
    result
}
