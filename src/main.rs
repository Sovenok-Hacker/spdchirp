mod crc16;
mod pac;

use std::{
    fs::{File, create_dir_all},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::exit,
    time::Duration,
};

use clap::{Parser, Subcommand, ValueEnum};
use comfy_table::Table;
use indicatif::{HumanBytes, ProgressBar, ProgressStyle};
use serde_json::{Map, Number, Value};

use crate::{
    MainSubcommand::Pac,
    PacSubcommand::{Crc, Extract, Info, Ls},
    pac::{
        CheckFlag::{self, MustDownload, NotChecked, Optional},
        FileFlag, FlashType, NandPageType, NandStrategy, PAC_MAGIC, PAC_R100_VERSION,
        PAC_R201_VERSION, PacEntry,
        PacError::{
            CRC1Mismatch, CRC2Mismatch, EncryptionUnsupported, FileIOError, MagicMismatch,
            UnsupportedVersion,
        },
        PacFile,
        PacVersion::{R100, R201},
        decode_zerocopy_utf16,
    },
};

#[derive(Parser)]
#[command(version = env!("CARGO_PKG_VERSION"), about = "Do Spreadtrum/Unisoc stuff", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: MainSubcommand,
}

#[derive(Subcommand)]
enum MainSubcommand {
    /// Works with PAC files
    Pac {
        #[command(subcommand)]
        cmd: PacSubcommand,
    },
}

#[derive(ValueEnum, Clone)]
enum Field {
    Id,
    Name,
    Size,
    Flag,
    CheckFlag,
    CanOmit,
    Addrs,
}

impl Field {
    pub fn extract_json(&self, e: &PacEntry) -> Value {
        match self {
            Self::Id => Value::String(e.file_id.clone()),
            Self::Name => Value::String(e.file_name.clone()),
            Self::Size => Value::Number(Number::from(e.file_size)),
            Self::Flag => match e.file_flag {
                FileFlag::NoFile => Value::String("no_file".to_string()),
                FileFlag::FileData => Value::String("file_data".to_string()),
                FileFlag::EmbeddedXML => Value::String("embedded_xml".to_string()),
            },
            Self::CheckFlag => match e.file_check_flag {
                CheckFlag::MustDownload => Value::String("must_download".to_string()),
                CheckFlag::Optional => Value::String("optional".to_string()),
                CheckFlag::NotChecked => Value::String("not_checked".to_string()),
            },
            Self::CanOmit => Value::Bool(e.can_omit),
            Self::Addrs => Value::Array(
                e.addrs
                    .iter()
                    .map(|a| Value::Number(Number::from(*a)))
                    .collect(),
            ),
        }
    }
    pub fn human_title(&self) -> String {
        String::from(match self {
            Self::Id => "ID",
            Self::Name => "Name",
            Self::Size => "Size",
            Self::Flag => "Flag",
            Self::CheckFlag => "Check flag",
            Self::CanOmit => "Can omit?",
            Self::Addrs => "Addresses",
        })
    }
}

#[derive(Subcommand)]
enum PacSubcommand {
    /// Print PAC file information (does not check CRC2 for speed)
    Info {
        /// The PAC file
        file: PathBuf,
    },
    /// Check CRC1 & CRC2
    Crc {
        /// The PAC file
        file: PathBuf,
    },
    /// List PAC entries (files inside) (does not check CRC2 for speed)
    Ls {
        /// The PAC file
        file: PathBuf,
        /// The entries' fields to display in the table/JSON
        #[arg(short, long, value_delimiter = ',', default_value = "id,name,size")]
        fields: Vec<Field>,
        /// Only display File Data entries (real files)
        #[arg(short = 'd', long)]
        only_data: bool,
        /// Output in machine-readable JSON format
        #[arg(short, long, default_value_if("pretty_json", "true", "true"))]
        json: bool,
        /// Pretty JSON output
        #[arg(short, long)]
        pretty_json: bool,
    },
    /// Extract specific files (or all files) from a PAC (does not check CRC2 for speed)
    Extract {
        /// The PAC file
        file: PathBuf,
        /// The output directory
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// All the file names to extract
        #[arg(value_name = "FILES")]
        files: Vec<String>,
    },
}

fn load_pac(path: &PathBuf, check_crc1: bool, check_crc2: bool) -> PacFile {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            println!("PAC file opening error: {}", e);
            exit(1);
        }
    };

    match PacFile::from_file(&mut file, check_crc1, check_crc2) {
        Ok(pac) => pac,
        Err(e) => {
            match e {
                FileIOError(e) => {
                    eprintln!("PAC file I/O error: {}", e);
                }
                UnsupportedVersion(version) => {
                    eprintln!(
                        "Unsupported PAC version: \"{}\", only \"{}\" and \"{}\" are currently supported",
                        version,
                        decode_zerocopy_utf16(PAC_R100_VERSION),
                        decode_zerocopy_utf16(PAC_R201_VERSION)
                    );
                }
                MagicMismatch(got) => {
                    eprintln!(
                        "Invalid PAC magic (expected {:#010x}, got {:#010x})",
                        PAC_MAGIC, got
                    );
                }
                CRC1Mismatch { read, computed } => {
                    eprintln!(
                        "Invalid CRC1 (read {:#06x}, computed {:#06x})",
                        read, computed
                    );
                }
                CRC2Mismatch { read, computed } => {
                    eprintln!(
                        "Invalid CRC2 (read {:#06x}, computed {:#06x})",
                        read, computed
                    );
                }
                EncryptionUnsupported => {
                    eprintln!("This PAC is encrypted. Encrypted PACs aren't (yet) supported");
                }
            }
            exit(1);
        }
    }
}

fn main() {
    let cli = Cli::parse();

    match cli.cmd {
        Pac { cmd } => match cmd {
            Info { file } => {
                let pac = load_pac(&file, true, false);

                println!(
                    "PAC version: {}",
                    match pac.version {
                        R100 => "R1.0.0",
                        R201 => "R2.0.1",
                    }
                );
                println!("Product name: {}", pac.product_name);
                println!("Product version: {}", pac.product_version);
                println!("Product alias: {}", pac.product_alias);
                println!("Mode: {}", pac.mode);
                println!(
                    "Flash type: {}",
                    match pac.flash_type {
                        FlashType::NAND => "NAND",
                        FlashType::NOR => "NOR",
                    }
                );
                println!(
                    "NAND strategy: {}",
                    match pac.nand_strategy {
                        NandStrategy::AlwaysRepartition => "ALWAYS REPARTITION",
                        NandStrategy::StopOnIncompatibility => "STOP ON INCOMPATIBILITY",
                        NandStrategy::IgnoreOnIncompatibility => "IGNORE ON INCOMPATIBILITY",
                        NandStrategy::RepartitionOnIncompatibility =>
                            "REPARTITION ON INCOMPATIBILITY",
                    }
                );
                println!(
                    "Is NV backup: {}",
                    match pac.is_nv_backup {
                        true => "YES",
                        false => "NO",
                    }
                );
                println!(
                    "NAND page type: {}",
                    match pac.nand_page_type {
                        NandPageType::Small => "SMALL",
                        NandPageType::Large => "LARGE",
                    }
                );
                println!(
                    "Is OMA DM: {}",
                    match pac.is_oma_dm {
                        true => "YES",
                        false => "NO",
                    }
                );
                println!("OMA DM flag: {}", pac.oma_dm_flag);
                println!(
                    "Is preload: {}",
                    match pac.is_preload {
                        true => "YES",
                        false => "NO",
                    }
                );
            }
            Ls {
                file,
                json,
                only_data,
                fields,
                pretty_json,
            } => {
                let pac = load_pac(&file, true, false);

                let ents = pac.files.iter().filter(|e| {
                    if let FileFlag::FileData = e.file_flag {
                        true
                    } else {
                        !only_data
                    }
                });

                if json {
                    let mut r: Vec<Value> = vec![];

                    for e in ents {
                        let mut hm: Map<String, Value> = Map::new();
                        for f in &fields {
                            hm.insert(
                                f.to_possible_value().unwrap().get_name().to_string(),
                                f.extract_json(e),
                            );
                        }
                        r.push(Value::Object(hm));
                    }

                    let json_str = (if pretty_json {
                        serde_json::to_string_pretty(&Value::Array(r))
                    } else {
                        serde_json::to_string(&Value::Array(r))
                    })
                    .unwrap();

                    println!("{}", json_str);
                } else {
                    let mut table = Table::new();

                    table.set_header(fields.iter().map(|f| f.human_title()));

                    for e in ents {
                        table.add_row(fields.iter().map(|f| {
                            match f {
                                Field::Id => e.file_id.clone(),
                                Field::Name => e.file_name.clone(),
                                Field::Size => HumanBytes(e.file_size as u64).to_string(),
                                Field::Addrs => e
                                    .addrs
                                    .iter()
                                    .map(|addr| format!("{:#010x}", addr))
                                    .collect::<Vec<String>>()
                                    .join(", "),
                                Field::Flag => (match e.file_flag {
                                    FileFlag::NoFile => "No file",
                                    FileFlag::FileData => "File data",
                                    FileFlag::EmbeddedXML => "Embedded XML",
                                })
                                .to_string(),
                                Field::CheckFlag => (match e.file_check_flag {
                                    MustDownload => "Must download",
                                    Optional => "Optional",
                                    NotChecked => "Not checked",
                                })
                                .to_string(),
                                Field::CanOmit => {
                                    (if e.can_omit { "YES" } else { "NO" }).to_string()
                                }
                            }
                        }));
                    }

                    println!("{}", table);
                }
            }
            Extract {
                file,
                output,
                files,
            } => {
                const CHUNK_SIZE: usize = 1_048_576;

                let output = match output {
                    Some(o) => o,
                    None => {
                        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("pac");
                        PathBuf::from(format!("{stem}-out"))
                    }
                };

                let pac = load_pac(&file, true, false);

                let mut inf = match File::open(&file) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("Failed to open the PAC file: {}", e);
                        exit(1);
                    }
                };

                let crc_pb = ProgressBar::new_spinner().with_style(
                    ProgressStyle::default_spinner()
                        .template("{spinner:.cyan} {msg}")
                        .unwrap(),
                );
                crc_pb.set_message("Checking CRC2 ...");
                crc_pb.enable_steady_tick(Duration::from_millis(100));
                match pac.verify_crc2(&mut inf) {
                    Ok(()) => crc_pb.finish_with_message("CRC2 is correct"),
                    Err(CRC2Mismatch { read, computed }) => {
                        crc_pb.finish_with_message(format!(
                            "CRC2 is invalid (read {:#06x}, computed {:#06x})",
                            read, computed
                        ));
                        exit(1);
                    }
                    Err(e) => {
                        crc_pb.finish_and_clear();
                        eprintln!("CRC2 check failed: {}", e);
                        exit(1);
                    }
                }

                if output.exists() {
                    if !output.is_dir() {
                        eprintln!(
                            "{} already exists and it is not a directory",
                            output.display()
                        );
                        exit(1);
                    }
                } else if let Err(e) = create_dir_all(&output) {
                    eprintln!("Failed to create the output directory: {}", e);
                    exit(1);
                }

                let file_style = ProgressStyle::with_template(
                    "{msg} [{bar:30.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec})",
                )
                .unwrap()
                .progress_chars("#>-");

                let mut chunk = vec![0u8; CHUNK_SIZE];
                let mut matched = vec![false; files.len()];

                for f in pac.files {
                    if !matches!(f.file_flag, FileFlag::FileData) {
                        continue;
                    }

                    let want = if files.is_empty() {
                        true
                    } else {
                        let mut hit = false;
                        for (i, name) in files.iter().enumerate() {
                            if name == &f.file_name {
                                matched[i] = true;
                                hit = true;
                            }
                        }
                        hit
                    };

                    if !want {
                        continue;
                    }

                    if f.file_name.is_empty() {
                        eprintln!(
                            "Not extracting entry with ID \"{}\", its name is empty",
                            f.file_id
                        );
                        continue;
                    }

                    let safe_name = match Path::new(&f.file_name).file_name() {
                        Some(n) => n,
                        None => {
                            eprintln!("Skipping invalid entry name \"{}\"", f.file_name);
                            continue;
                        }
                    };

                    let mut of = match File::create(output.join(safe_name)) {
                        Ok(out) => out,
                        Err(e) => {
                            eprintln!("Failed to create \"{}\": {}", f.file_name, e);
                            exit(1);
                        }
                    };

                    let size: u64 = f.file_size.into();

                    if let Err(e) = inf.seek(SeekFrom::Start(f.data_offset)) {
                        eprintln!("Failed to seek to \"{}\": {}", f.file_name, e);
                        exit(1);
                    }

                    let pb = ProgressBar::new(size).with_style(file_style.clone());
                    pb.set_message(f.file_name.clone());

                    let mut remaining = size;
                    while remaining > 0 {
                        let sz = remaining.min(CHUNK_SIZE as u64) as usize;
                        if let Err(e) = inf.read_exact(&mut chunk[..sz]) {
                            pb.finish_and_clear();
                            eprintln!("Failed to read \"{}\": {}", f.file_name, e);
                            exit(1);
                        }
                        if let Err(e) = of.write_all(&chunk[..sz]) {
                            pb.finish_and_clear();
                            eprintln!("Failed to write \"{}\": {}", f.file_name, e);
                            exit(1);
                        }
                        pb.inc(sz as u64);
                        remaining -= sz as u64;
                    }

                    pb.finish_with_message(format!("Extracted \"{}\"", f.file_name));
                }

                let mut missing = false;
                for (name, was_matched) in files.iter().zip(matched) {
                    if !was_matched {
                        eprintln!("Entry not found in PAC: \"{}\"", name);
                        missing = true;
                    }
                }
                if missing {
                    exit(1);
                }
            }
            Crc { file } => {
                let pac = load_pac(&file, false, false);
                let mut f = match File::open(&file) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("File opening error: {}", e);
                        exit(1);
                    }
                };

                let pb = ProgressBar::new_spinner().with_style(
                    ProgressStyle::default_spinner()
                        .template("{spinner:.cyan} {msg}")
                        .unwrap(),
                );
                pb.set_message("Checking CRC1 ...");
                pb.enable_steady_tick(Duration::from_millis(100));
                match pac.verify_crc1(&mut f) {
                    Ok(()) => pb.finish_with_message("CRC1 is correct"),
                    Err(CRC1Mismatch { read, computed }) => pb.finish_with_message(format!(
                        "CRC1 is invalid (read {:#06x}, computed {:#06x})",
                        read, computed
                    )),
                    Err(_) => unreachable!(),
                }

                let pb = ProgressBar::new_spinner().with_style(
                    ProgressStyle::default_spinner()
                        .template("{spinner:.cyan} {msg}")
                        .unwrap(),
                );
                pb.set_message("Checking CRC2 ...");
                pb.enable_steady_tick(Duration::from_millis(100));
                match pac.verify_crc2(&mut f) {
                    Ok(()) => pb.finish_with_message("CRC2 is correct"),
                    Err(CRC2Mismatch { read, computed }) => pb.finish_with_message(format!(
                        "CRC2 is invalid (read {:#06x}, computed {:#06x})",
                        read, computed
                    )),
                    Err(_) => unreachable!(),
                }
            }
        },
    }
}
