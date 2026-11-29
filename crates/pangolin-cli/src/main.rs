use std::env;
use std::process::{Command, ExitCode};

use chrono::Utc;
use vault_core::advanced::hibp_k_anonymity_parts;
use vault_core::{
    compute_totp, generate_passphrase, generate_password, PasswordOptions, TotpAlgorithm,
    TotpConfig,
};

fn print_help() {
    println!(
        "pangolin-cli v{} — Zero-Knowledge Password Manager CLI

USAGE:
  pangolin gen [length]             Generate a strong CSPRNG password (default: 24)
  pangolin passphrase [words]       Generate a Diceware passphrase (default: 5)
  pangolin totp <base32_secret>     Compute current 6-digit RFC 6238 TOTP code
  pangolin hibp <password>          Compute SHA-1 k-anonymity prefix for HIBP check
  pangolin run -- <cmd> [args...]   Run command with PANGOLIN_SESSION=1 (no .env written)
  pangolin completions <shell>      Print shell completion script (bash|zsh|fish)
  pangolin --version                Print version
",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "--version" | "-V" => {
            println!("pangolin {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "gen" => {
            let length = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(24);
            let opts = PasswordOptions {
                length,
                uppercase: true,
                lowercase: true,
                digits: true,
                symbols: true,
                exclude_ambiguous: true,
            };
            match generate_password(&opts) {
                Ok(pw) => {
                    println!("{pw}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "passphrase" => {
            let words = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
            match generate_passphrase(words, "-") {
                Ok(p) => {
                    println!("{p}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "totp" => {
            let Some(secret) = args.get(1) else {
                eprintln!("usage: pangolin totp <base32_secret>");
                return ExitCode::FAILURE;
            };
            let now = Utc::now().timestamp() as u64;
            match compute_totp(
                &TotpConfig {
                    secret_base32: secret.clone(),
                    digits: 6,
                    period: 30,
                    algorithm: TotpAlgorithm::Sha1,
                },
                now,
            ) {
                Ok(code) => {
                    println!("{code}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "hibp" => {
            let Some(pw) = args.get(1) else {
                eprintln!("usage: pangolin hibp <password>");
                return ExitCode::FAILURE;
            };
            let (prefix, suffix) = hibp_k_anonymity_parts(pw);
            println!("prefix={prefix} suffix={suffix}");
            ExitCode::SUCCESS
        }
        "run" => {
            let sep = args.iter().position(|a| a == "--");
            let Some(idx) = sep else {
                eprintln!("usage: pangolin run -- <command> [args...]");
                return ExitCode::FAILURE;
            };
            let cmd_args = &args[idx + 1..];
            if cmd_args.is_empty() {
                eprintln!("missing command after --");
                return ExitCode::FAILURE;
            }
            match Command::new(&cmd_args[0])
                .args(&cmd_args[1..])
                .env("PANGOLIN_SESSION", "1")
                .env(
                    "PANGOLIN_CI_MODE",
                    if env::var("PANGOLIN_SERVICE_TOKEN").is_ok() {
                        "1"
                    } else {
                        "0"
                    },
                )
                .status()
            {
                Ok(status) if status.success() => ExitCode::SUCCESS,
                _ => ExitCode::FAILURE,
            }
        }
        "completions" => {
            let shell = args.get(1).map(|s| s.as_str()).unwrap_or("bash");
            match shell {
                "bash" => println!("complete -W \"gen passphrase totp hibp run git-credential completions\" pangolin"),
                "zsh" => println!("compdef '_arguments \"1: :(gen passphrase totp hibp run git-credential completions)\"' pangolin"),
                "fish" => println!("complete -c pangolin -f -a \"gen passphrase totp hibp run git-credential completions\""),
                _ => {
                    eprintln!("unsupported shell: {shell}");
                    return ExitCode::FAILURE;
                }
            }
            ExitCode::SUCCESS
        }
        "git-credential" => {
            use std::io::{self, BufRead};
            let action = args.get(1).map(|s| s.as_str()).unwrap_or("get");
            match action {
                "get" => {
                    let mut host = String::new();
                    let mut username = String::new();
                    for line in io::stdin().lock().lines().map_while(Result::ok) {
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once('=') {
                            if k == "host" {
                                host = v.to_string();
                            } else if k == "username" {
                                username = v.to_string();
                            }
                        }
                    }
                    let env_user = env::var("PANGOLIN_GIT_USER").ok();
                    let env_pass = env::var("PANGOLIN_GIT_TOKEN").ok();
                    if let (Some(u), Some(p)) = (env_user.or_else(|| (!username.is_empty()).then_some(username)), env_pass) {
                        if !host.is_empty() {
                            println!("host={host}");
                        }
                        println!("username={u}");
                        println!("password={p}");
                        println!();
                    }
                    ExitCode::SUCCESS
                }
                "store" | "erase" => ExitCode::SUCCESS,
                _ => {
                    eprintln!("usage: pangolin git-credential <get|store|erase>");
                    ExitCode::FAILURE
                }
            }
        }
        "export-k8s" => {
            let name = args.get(1).map(|s| s.as_str()).unwrap_or("pangolin-secret");
            let key = args.get(2).map(|s| s.as_str()).unwrap_or("SECRET");
            let val = args.get(3).map(|s| s.as_str()).unwrap_or("");
            println!(
                "apiVersion: v1\nkind: Secret\nmetadata:\n  name: {name}\ntype: Opaque\nstringData:\n  {key}: \"{val}\""
            );
            ExitCode::SUCCESS
        }
        "export-tfvars" => {
            let key = args.get(1).map(|s| s.as_str()).unwrap_or("secret");
            let val = args.get(2).map(|s| s.as_str()).unwrap_or("");
            println!("{}", serde_json::json!({ key: val }));
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            print_help();
            ExitCode::FAILURE
        }
    }
}
