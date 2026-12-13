use gensye_chain::{
    DevnetPolicy, Hash256, NetworkParams,
    compression::{self, Error, ObjectKind, stream::Policy},
    network::{decode_block, decode_transaction},
};
use std::{
    error::Error as StdError,
    ffi::OsString,
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str =
    "+gensye-quanta pack <transaction|block> <canonical-input> <envelope-output> [policy]
gensye-quanta unpack <transaction|block> <envelope-input> <canonical-output> [expected-sha256]

Policies: fast (default), compact, reference, literal, lz4, zstd.
The optional SHA-256 is over the original canonical file.
The tool checks MAINNET encodings and limits. Consensus acceptance requires
the original chain context. Output files are published only on success.
";

fn check_encoding(
    kind: ObjectKind,
    bytes: &[u8],
    params: &NetworkParams,
) -> Result<(), Box<dyn StdError>> {
    match kind {
        ObjectKind::Transaction => {
            decode_transaction(bytes, params)?;
        }
        ObjectKind::Block => {
            decode_block(bytes, params, &DevnetPolicy::for_network(params))?;
        }
    }
    Ok(())
}

fn run(args: &[OsString]) -> Result<(), Box<dyn StdError>> {
    if args.is_empty() || args == ["--help"] {
        print!("{USAGE}");
        return Ok(());
    }
    if args == ["--version"] {
        println!("{}", gensye_chain::release::version_line("gensye-quanta"));
        return Ok(());
    }
    let [command, kind, input, output, options @ ..] = args else {
        return Err(Error::Format("arguments (see --help)").into());
    };
    if options.len() > 1 {
        return Err(Error::Format("arguments (see --help)").into());
    }
    let kind = match kind.to_str() {
        Some("transaction") => ObjectKind::Transaction,
        Some("block") => ObjectKind::Block,
        _ => return Err(Error::Unsupported("object kind (see --help)").into()),
    };
    let option = options
        .first()
        .map(|value| value.to_str().ok_or(Error::Format("non-UTF-8 option")))
        .transpose()?;
    let params = NetworkParams::mainnet_candidate();
    let source = File::open(input)?;
    let output = Path::new(output);
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    match command.to_str() {
        Some("pack") => {
            let policy = match option {
                None | Some("fast") => Policy::Fast,
                Some("compact") => Policy::Compact,
                Some("reference") => Policy::Reference,
                Some("literal") => Policy::Literal,
                Some("lz4") => Policy::Lz4,
                Some("zstd") => Policy::Zstd,
                _ => return Err(Error::Unsupported("codec policy (see --help)").into()),
            };
            let maximum = kind.canonical_limit(&params);
            let mut canonical = Vec::new();
            source
                .take(maximum as u64 + 1)
                .read_to_end(&mut canonical)?;
            if canonical.len() > maximum {
                return Err(Error::Limit("canonical input bytes").into());
            }
            check_encoding(kind, &canonical, &params)?;
            compression::pack(
                kind,
                &canonical,
                BufWriter::new(staged.as_file_mut()),
                &params,
                policy,
            )?;
        }
        Some("unpack") => {
            let expected = option.map(Hash256::from_hex).transpose()?;
            let canonical = compression::unpack(kind, BufReader::new(source), &params, expected)?;
            check_encoding(kind, &canonical, &params)?;
            staged.as_file_mut().write_all(&canonical)?;
        }
        _ => return Err(Error::Unsupported("command (see --help)").into()),
    }
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(output)
        .map_err(|error| error.error)?;
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gensye-quanta: {error}");
            ExitCode::FAILURE
        }
    }
}
