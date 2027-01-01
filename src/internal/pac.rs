use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use thiserror::Error;
use zerocopy::byteorder::little_endian::{U16, U32};
use zerocopy::{FromBytes, IntoBytes};

use crate::internal::crc16::crc16;

pub const PAC_MAGIC: u32 = 0xFFFAFFFA;
pub const PAC_HEADER_SIZE: usize = 2124;
pub const PAC_ENTRY_SIZE: usize = 2580;
pub const PAC_R100_VERSION: &[u8; 48] =
    b"B\0P\0_\0R\x001\0.\x000\0.\x000\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"; // "BP_R1.0.0" in UTF-16
pub const PAC_R201_VERSION: &[u8; 44] =
    b"B\0P\0_\0R\x002\0.\x000\0.\x001\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"; // "BP_R2.0.1" in UTF-16

#[derive(Error, Debug)]
pub enum PacError {
    #[error("File I/O error")]
    FileIOError(#[from] io::Error),
    #[error("Unsupported BP version")]
    UnsupportedVersion(String),
    #[error("Magic mismatch")]
    MagicMismatch(u32),
    #[error("CRC1 mismatch")]
    CRC1Mismatch { read: u16, computed: u16 },
    #[error("CRC2 mismatch")]
    CRC2Mismatch { read: u16, computed: u16 },
    #[error("Encrypted PACs are unsupported")]
    EncryptionUnsupported,
}

pub enum PacVersion {
    R100,
    R201,
}

/// Raw PAC R1.0.0 header (BIN_PACKET_HEADER_T)
#[derive(FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct Pac100HeaderRaw {
    pub sz_version: [u8; 48],
    pub dw_size: U32,
    pub sz_prd_name: [u8; 512],
    pub sz_prd_version: [u8; 512],
    pub n_file_count: U32,
    pub dw_file_offset: U32,
    pub dw_mode: U32,
    pub dw_flash_type: U32,
    pub dw_nand_strategy: U32,
    pub dw_is_nv_backup: U32,
    pub dw_nand_page_type: U32,
    pub sz_prd_alias: [u8; 200],
    pub dw_oma_dm_product_flag: U32,
    pub dw_is_oma_dm: U32,
    pub dw_is_preload: U32,
    pub dw_reserved: [U32; 200],
    pub dw_magic: U32,
    pub w_crc1: U16,
    pub w_crc2: U16,
}

/// Raw PAC R1.0.0 file table entry (FILE_T)
#[derive(FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct Pac100EntryRaw {
    pub dw_size: U32,
    pub sz_file_id: [u8; 512],
    pub sz_file_name: [u8; 512],
    pub sz_file_version: [u8; 512],
    pub n_file_size: U32,
    pub n_file_flag: U32,
    pub n_check_flag: U32,
    pub dw_data_offset: U32,
    pub dw_can_omit_flag: U32,
    pub dw_addr_num: U32,
    pub dw_addr: [U32; 5],
    pub dw_reserved: [U32; 249],
}

/// Raw PAC R2.0.1 header (BIN_PACKET_HEADER_T)
#[derive(FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct Pac201HeaderRaw {
    pub sz_version: [u8; 44],
    pub dw_hi_size: U32,
    pub dw_lo_size: U32,
    pub sz_prd_name: [u8; 512],
    pub sz_prd_version: [u8; 512],
    pub n_file_count: U32,
    pub dw_file_offset: U32,
    pub dw_mode: U32,
    pub dw_flash_type: U32,
    pub dw_nand_strategy: U32,
    pub dw_is_nv_backup: U32,
    pub dw_nand_page_type: U32,
    pub sz_prd_alias: [u8; 200],
    pub dw_oma_dm_product_flag: U32,
    pub dw_is_oma_dm: U32,
    pub dw_is_preload: U32,
    pub w_encrypted: U16,
    pub w_ftcrc: U16,
    pub dw_ft_org_size: U32,
    pub dw_ft_encryptedsize: U32,
    pub dw_reserved: [U32; 197],
    pub dw_magic: U32,
    pub w_crc1: U16,
    pub w_crc2: U16,
}

/// Raw PAC R2.0.1 file table entry (FILE_T)
#[derive(FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct Pac201EntryRaw {
    pub dw_size: U32,
    pub sz_file_id: [u8; 512],
    pub sz_file_name: [u8; 512],
    pub sz_file_version: [u8; 504],
    pub dw_hi_file_size: U32,
    pub dw_hi_data_offset: U32,
    pub dw_lo_file_size: U32,
    pub n_file_flag: U32,
    pub n_check_flag: U32,
    pub dw_lo_data_offset: U32,
    pub dw_can_omit_flag: U32,
    pub dw_addr_num: U32,
    pub dw_addr: [U32; 5],
    pub dw_reserved: [U32; 249],
}

/// Any-version, raw PAC header (BIN_PACKET_HEADER_T)
pub enum PacHeaderRaw {
    R100(Pac100HeaderRaw),
    R201(Pac201HeaderRaw),
}

/// Any-version, raw PAC R2.0.1 file table entry (FILE_T)
pub enum PacEntryRaw {
    R100(Pac100EntryRaw),
    R201(Pac201EntryRaw),
}

pub enum FileFlag {
    NoFile,
    FileData,
    EmbeddedXML,
}

pub enum CheckFlag {
    MustDownload,
    Optional,
    NotChecked,
}

pub enum FlashType {
    Nor,
    Nand,
}

pub enum NandStrategy {
    AlwaysRepartition,
    StopOnIncompatibility,
    IgnoreOnIncompatibility,
    RepartitionOnIncompatibility,
}

pub enum NandPageType {
    Small,
    Large,
}

/// High-level PAC entry structure
pub struct PacEntry {
    pub file_id: String,
    pub file_name: String,
    pub file_size: u64,
    pub file_flag: FileFlag,
    pub file_check_flag: CheckFlag,
    pub can_omit: bool,
    pub addrs: Vec<u32>,
    pub data_offset: u64,
    pub raw: PacEntryRaw,
}

/// High-level PAC file structure
pub struct PacFile {
    pub version: PacVersion,
    pub files: Vec<PacEntry>,
    pub product_name: String,
    pub product_version: String,
    pub mode: u32,
    pub flash_type: FlashType,
    pub nand_strategy: NandStrategy,
    pub is_nv_backup: bool,
    pub nand_page_type: NandPageType,
    pub product_alias: String,
    pub oma_dm_flag: u32,
    pub is_oma_dm: bool,
    pub is_preload: bool,
    pub raw_header: PacHeaderRaw,
}

pub fn decode_zerocopy_utf16(b: &[u8]) -> String {
    if let Ok(u16_slice) = <[U16]>::ref_from_bytes(b) {
        let u16_vec: Vec<u16> = u16_slice
            .iter()
            .map(|u| u.get())
            .take_while(|&c| c != 0)
            .collect();
        String::from_utf16_lossy(&u16_vec)
    } else {
        String::new()
    }
}

impl PacFile {
    pub fn from_file(
        file: &mut File,
        check_crc1: bool,
        check_crc2: bool,
    ) -> Result<Self, PacError> {
        let mut header_bytes: [u8; PAC_HEADER_SIZE] = [0; PAC_HEADER_SIZE];
        file.read_exact(&mut header_bytes)?;

        if header_bytes[..44] == *PAC_R201_VERSION {
            let raw_header: Pac201HeaderRaw =
                Pac201HeaderRaw::read_from_bytes(&header_bytes).unwrap();

            if raw_header.dw_magic != PAC_MAGIC {
                return Err(PacError::MagicMismatch(raw_header.dw_magic.get()));
            }

            if raw_header.w_encrypted != 0 {
                return Err(PacError::EncryptionUnsupported);
            }

            let file_count = raw_header.n_file_count.get();
            let mut files: Vec<PacEntry> = Vec::with_capacity(file_count as usize);
            let mut entry_bytes: [u8; PAC_ENTRY_SIZE] = [0; PAC_ENTRY_SIZE];

            file.seek(SeekFrom::Start(raw_header.dw_file_offset.get().into()))?;

            for _ in 0..file_count {
                file.read_exact(&mut entry_bytes)?;
                let raw_entry: Pac201EntryRaw =
                    Pac201EntryRaw::read_from_bytes(&entry_bytes).unwrap();

                let flag = raw_entry.n_file_flag.get();
                let file_flag = if flag == 2 {
                    FileFlag::EmbeddedXML
                } else if flag & 1 != 0 {
                    FileFlag::FileData
                } else {
                    FileFlag::NoFile
                };

                let file_check_flag = if flag & 0x100 != 0 {
                    CheckFlag::MustDownload
                } else if raw_entry.dw_can_omit_flag.get() != 0 {
                    CheckFlag::NotChecked
                } else {
                    CheckFlag::Optional
                };

                files.push(PacEntry {
                    file_id: decode_zerocopy_utf16(&raw_entry.sz_file_id),
                    file_name: decode_zerocopy_utf16(&raw_entry.sz_file_name),
                    file_size: (raw_entry.dw_hi_file_size.get() as u64) << 32
                        | (raw_entry.dw_lo_file_size.get() as u64),
                    file_flag,
                    file_check_flag,
                    can_omit: raw_entry.dw_can_omit_flag.get() != 0,
                    addrs: raw_entry.dw_addr
                        [..(raw_entry.dw_addr_num.get() as usize).min(raw_entry.dw_addr.len())]
                        .iter()
                        .map(|a| a.get())
                        .collect(),
                    data_offset: ((raw_entry.dw_hi_data_offset.get() as u64) << 32)
                        | (raw_entry.dw_lo_data_offset.get() as u64),
                    raw: PacEntryRaw::R201(raw_entry),
                });
            }

            let flash_type = match raw_header.dw_flash_type.get() {
                0 => FlashType::Nor,
                1 => FlashType::Nand,
                _ => FlashType::Nand,
            };

            let nand_strategy = match raw_header.dw_nand_strategy.get() {
                1 => NandStrategy::StopOnIncompatibility,
                2 => NandStrategy::IgnoreOnIncompatibility,
                3 => NandStrategy::RepartitionOnIncompatibility,
                _ => NandStrategy::AlwaysRepartition,
            };

            let nand_page_type = match raw_header.dw_nand_page_type.get() {
                1 => NandPageType::Large,
                _ => NandPageType::Small,
            };

            let _self = Self {
                version: PacVersion::R201,
                files,
                product_name: decode_zerocopy_utf16(&raw_header.sz_prd_name),
                product_version: decode_zerocopy_utf16(&raw_header.sz_prd_version),
                mode: raw_header.dw_mode.get(),
                flash_type,
                nand_strategy,
                is_nv_backup: raw_header.dw_is_nv_backup.get() != 0,
                nand_page_type,
                product_alias: decode_zerocopy_utf16(&raw_header.sz_prd_alias),
                oma_dm_flag: raw_header.dw_oma_dm_product_flag.get(),
                is_oma_dm: raw_header.dw_is_oma_dm.get() != 0,
                is_preload: raw_header.dw_is_preload.get() != 0,
                raw_header: PacHeaderRaw::R201(raw_header),
            };

            if check_crc1 {
                _self.verify_crc1(file)?;
            }
            if check_crc2 {
                _self.verify_crc2(file)?;
            }

            Ok(_self)
        } else if header_bytes[..48] == *PAC_R100_VERSION {
            let raw_header: Pac100HeaderRaw =
                Pac100HeaderRaw::read_from_bytes(&header_bytes).unwrap();

            if raw_header.dw_magic != PAC_MAGIC {
                return Err(PacError::MagicMismatch(raw_header.dw_magic.get()));
            }

            let file_count = raw_header.n_file_count.get();
            let mut files: Vec<PacEntry> = Vec::with_capacity(file_count as usize);
            let mut entry_bytes: [u8; PAC_ENTRY_SIZE] = [0; PAC_ENTRY_SIZE];

            file.seek(SeekFrom::Start(raw_header.dw_file_offset.get().into()))?;

            for _ in 0..file_count {
                file.read_exact(&mut entry_bytes)?;
                let raw_entry: Pac100EntryRaw =
                    Pac100EntryRaw::read_from_bytes(&entry_bytes).unwrap();

                let flag = raw_entry.n_file_flag.get();
                let file_flag = if flag == 2 {
                    FileFlag::EmbeddedXML
                } else if flag & 1 != 0 {
                    FileFlag::FileData
                } else {
                    FileFlag::NoFile
                };

                let file_check_flag = if flag & 0x100 != 0 {
                    CheckFlag::MustDownload
                } else if raw_entry.dw_can_omit_flag.get() != 0 {
                    CheckFlag::NotChecked
                } else {
                    CheckFlag::Optional
                };

                files.push(PacEntry {
                    file_id: decode_zerocopy_utf16(&raw_entry.sz_file_id),
                    file_name: decode_zerocopy_utf16(&raw_entry.sz_file_name),
                    file_size: raw_entry.n_file_size.get() as u64,
                    file_flag,
                    file_check_flag,
                    can_omit: raw_entry.dw_can_omit_flag.get() != 0,
                    addrs: raw_entry.dw_addr
                        [..(raw_entry.dw_addr_num.get() as usize).min(raw_entry.dw_addr.len())]
                        .iter()
                        .map(|a| a.get())
                        .collect(),
                    data_offset: raw_entry.dw_data_offset.get() as u64,
                    raw: PacEntryRaw::R100(raw_entry),
                });
            }

            let flash_type = match raw_header.dw_flash_type.get() {
                0 => FlashType::Nor,
                1 => FlashType::Nand,
                _ => FlashType::Nand,
            };

            let nand_strategy = match raw_header.dw_nand_strategy.get() {
                1 => NandStrategy::StopOnIncompatibility,
                2 => NandStrategy::IgnoreOnIncompatibility,
                3 => NandStrategy::RepartitionOnIncompatibility,
                _ => NandStrategy::AlwaysRepartition,
            };

            let nand_page_type = match raw_header.dw_nand_page_type.get() {
                1 => NandPageType::Large,
                _ => NandPageType::Small,
            };

            let _self = Self {
                version: PacVersion::R100,
                files,
                product_name: decode_zerocopy_utf16(&raw_header.sz_prd_name),
                product_version: decode_zerocopy_utf16(&raw_header.sz_prd_version),
                mode: raw_header.dw_mode.get(),
                flash_type,
                nand_strategy,
                is_nv_backup: raw_header.dw_is_nv_backup.get() != 0,
                nand_page_type,
                product_alias: decode_zerocopy_utf16(&raw_header.sz_prd_alias),
                oma_dm_flag: raw_header.dw_oma_dm_product_flag.get(),
                is_oma_dm: raw_header.dw_is_oma_dm.get() != 0,
                is_preload: raw_header.dw_is_preload.get() != 0,
                raw_header: PacHeaderRaw::R100(raw_header),
            };

            if check_crc1 {
                _self.verify_crc1(file)?;
            }
            if check_crc2 {
                _self.verify_crc2(file)?;
            }

            Ok(_self)
        } else {
            Err(PacError::UnsupportedVersion(decode_zerocopy_utf16(
                &header_bytes[..44],
            )))
        }
    }

    pub fn verify_crc1(&self, file: &mut File) -> Result<(), PacError> {
        file.seek(SeekFrom::Start(0))?;

        let mut header_bytes: [u8; PAC_HEADER_SIZE] = [0; PAC_HEADER_SIZE];
        file.read_exact(&mut header_bytes)?;

        let read = match &self.raw_header {
            PacHeaderRaw::R100(_) => Pac100HeaderRaw::read_from_bytes(&header_bytes)
                .unwrap()
                .w_crc1
                .get(),
            PacHeaderRaw::R201(_) => Pac201HeaderRaw::read_from_bytes(&header_bytes)
                .unwrap()
                .w_crc1
                .get(),
        };

        let mut computed_crc16: u16 = 0;
        crc16(&mut computed_crc16, &header_bytes[..(PAC_HEADER_SIZE - 4)]);

        if computed_crc16 != read {
            Err(PacError::CRC1Mismatch {
                read,
                computed: computed_crc16,
            })
        } else {
            Ok(())
        }
    }

    pub fn verify_crc2(&self, file: &mut File) -> Result<(), PacError> {
        const CHUNK_SIZE: usize = 1_048_576;

        let (file_offset, file_count, read) = match &self.raw_header {
            PacHeaderRaw::R100(h) => (
                h.dw_file_offset.get() as u64,
                h.n_file_count.get() as usize,
                h.w_crc2.get(),
            ),
            PacHeaderRaw::R201(h) => (
                h.dw_file_offset.get() as u64,
                h.n_file_count.get() as usize,
                h.w_crc2.get(),
            ),
        };

        let mut computed_crc16: u16 = 0;

        file.seek(SeekFrom::Start(file_offset))?;
        let mut table_buf = vec![0u8; PAC_ENTRY_SIZE * file_count];
        file.read_exact(&mut table_buf)?;
        crc16(&mut computed_crc16, &table_buf);

        let mut chunk = vec![0u8; CHUNK_SIZE];
        for entry in &self.files {
            if entry.file_size > 0 {
                let offset = match &entry.raw {
                    PacEntryRaw::R100(e) => e.dw_data_offset.get() as u64,
                    PacEntryRaw::R201(e) => {
                        ((e.dw_hi_data_offset.get() as u64) << 32)
                            | (e.dw_lo_data_offset.get() as u64)
                    }
                };
                file.seek(SeekFrom::Start(offset))?;
                let mut remaining = entry.file_size;
                while remaining > 0 {
                    let sz = remaining.min(CHUNK_SIZE as u64) as usize;
                    file.read_exact(&mut chunk[..sz])?;
                    crc16(&mut computed_crc16, &chunk[..sz]);
                    remaining -= sz as u64;
                }
            }
        }

        if computed_crc16 != read {
            Err(PacError::CRC2Mismatch {
                read,
                computed: computed_crc16,
            })
        } else {
            Ok(())
        }
    }
}
