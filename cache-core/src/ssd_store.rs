use crate::{
    compute_aligned_layout, crc32, AlignedLayout, BlockKey, CacheSlot, SuperblockHeader,
    CACHE_BLOCK_SIZE, CACHE_STATE_CHECKPOINT, CACHE_STATE_CLEAN, CACHE_STATE_DIRTY,
    SSD_SLOT_HEADER_SIZE, SSD_SLOT_STRIDE, SUPERBLOCK_A_OFFSET, SUPERBLOCK_B_OFFSET,
    SUPERBLOCK_MAGIC, SUPERBLOCK_SECTOR_SIZE, SUPERBLOCK_VERSION,
};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
use std::os::windows::fs::{FileExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(unix)]
use std::os::unix::fs::FileExt;

const BLOCK_MAGIC: [u8; 4] = *b"RB04";

#[cfg(windows)]
const FILE_FLAG_RANDOM_ACCESS: u32 = 0x1000_0000;
#[cfg(windows)]
const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
#[cfg(windows)]
const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80C8;

#[cfg(windows)]
#[repr(C)]
struct FileZeroDataInformation {
    file_offset: i64,
    beyond_final_zero: i64,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn DeviceIoControl(
        hdevice: *mut std::ffi::c_void,
        dw_io_control_code: u32,
        lp_in_buffer: *const std::ffi::c_void,
        n_in_buffer_size: u32,
        lp_out_buffer: *mut std::ffi::c_void,
        n_out_buffer_size: u32,
        lp_bytes_returned: *mut u32,
        lp_overlapped: *mut std::ffi::c_void,
    ) -> i32;
}

/// Marca `rustcache.bin` como archivo sparse en NTFS para evitar rellenos de 60 GB con ceros.
#[cfg(windows)]
fn mark_file_sparse(file: &File) {
    let mut returned = 0u32;
    unsafe {
        let _ = DeviceIoControl(
            file.as_raw_handle() as *mut std::ffi::c_void,
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
    }
}

#[cfg(windows)]
fn punch_sparse_hole(file: &File, start_offset: u64, end_offset: u64) {
    if end_offset <= start_offset {
        return;
    }
    let info = FileZeroDataInformation {
        file_offset: start_offset as i64,
        beyond_final_zero: end_offset as i64,
    };
    let mut returned = 0u32;
    unsafe {
        let _ = DeviceIoControl(
            file.as_raw_handle() as *mut std::ffi::c_void,
            FSCTL_SET_ZERO_DATA,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<FileZeroDataInformation>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
    }
}

#[cfg(not(windows))]
fn mark_file_sparse(_file: &File) {}

#[cfg(not(windows))]
fn punch_sparse_hole(_file: &File, _start_offset: u64, _end_offset: u64) {}

pub struct SsdBackingStore {
    file: File,
    pub layout: AlignedLayout,
    pub source_root_hash: u64,
    generation: AtomicU64,
    pub recovered_warm: bool,
}

fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        #[cfg(windows)]
        let n = file.seek_read(buf, offset)?;
        #[cfg(unix)]
        let n = file.read_at(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF en rustcache.bin"));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

fn write_exact_at(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        #[cfg(windows)]
        let n = file.seek_write(buf, offset)?;
        #[cfg(unix)]
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "Escritura cero en rustcache.bin"));
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

fn slots_as_bytes(slots: &[CacheSlot]) -> &[u8] {
    unsafe {
        std::slice::from_raw_parts(
            slots.as_ptr() as *const u8,
            slots.len() * std::mem::size_of::<CacheSlot>(),
        )
    }
}

fn slots_as_bytes_mut(slots: &mut [CacheSlot]) -> &mut [u8] {
    unsafe {
        std::slice::from_raw_parts_mut(
            slots.as_mut_ptr() as *mut u8,
            slots.len() * std::mem::size_of::<CacheSlot>(),
        )
    }
}

impl SsdBackingStore {
    /// Abre o crea `rustcache.bin` (sparse en NTFS), busca el superbloque A/B válido más reciente
    /// y recupera el índice en caliente de forma 100% segura frente a apagones.
    pub fn open_or_create(
        path: &Path,
        max_cache_bytes: u64,
        source_root_hash: u64,
    ) -> io::Result<(Self, Vec<CacheSlot>)> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let layout = compute_aligned_layout(max_cache_bytes);
        if layout.slot_count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Espacio asignado demasiado pequeño para la caché SSD.",
            ));
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(windows)]
        {
            opts.custom_flags(FILE_FLAG_RANDOM_ACCESS);
        }
        let file = opts.open(path)?;
        mark_file_sparse(&file);

        let mut slots = vec![CacheSlot::empty(); layout.slot_count as usize];
        let mut best_gen = 0u64;
        let mut recovered_warm = false;

        if file.metadata()?.len() == layout.total_file_bytes {
            let mut candidates = Vec::new();
            for off in [SUPERBLOCK_A_OFFSET, SUPERBLOCK_B_OFFSET] {
                let mut sector = [0u8; SUPERBLOCK_SECTOR_SIZE];
                if read_exact_at(&file, off, &mut sector).is_ok() {
                    if let Some(sb) = SuperblockHeader::from_sector_bytes(&sector) {
                        let valid_geom = (sb.state == CACHE_STATE_CLEAN
                            || sb.state == CACHE_STATE_CHECKPOINT)
                            && sb.block_size == CACHE_BLOCK_SIZE
                            && sb.slot_count == layout.slot_count
                            && sb.data_start_offset == layout.data_start_offset
                            && sb.source_root_hash == source_root_hash
                            && (sb.meta_offset == layout.meta_a_offset
                                || sb.meta_offset == layout.meta_b_offset);
                        if valid_geom {
                            candidates.push(sb);
                        }
                    }
                }
            }
            // Probar primero el superbloque de generación más alta; si fallara CRC, caer al anterior
            candidates.sort_by(|a, b| b.generation.cmp(&a.generation));
            for sb in candidates {
                if read_exact_at(&file, sb.meta_offset, slots_as_bytes_mut(&mut slots)).is_ok()
                    && crc32(slots_as_bytes(&slots)) == sb.metadata_crc32
                {
                    best_gen = sb.generation;
                    recovered_warm = true;
                    break;
                }
                slots.fill(CacheSlot::empty());
            }
        } else {
            file.set_len(layout.total_file_bytes)?;
        }

        Ok((
            Self {
                file,
                layout,
                source_root_hash,
                generation: AtomicU64::new(best_gen),
                recovered_warm,
            },
            slots,
        ))
    }

    /// Escribe un bloque de 64 KB con cabecera autoverificable (32 B) + compresión LZ4 opcional.
    /// Devuelve `(pages_4k_escritas, fue_comprimido)` para minimizar TBW y lecturas futuras.
    pub fn write_slot_block(
        &self,
        global_slot_idx: usize,
        key: BlockKey,
        raw_block: &[u8; CACHE_BLOCK_SIZE as usize],
        enable_lz4: bool,
    ) -> io::Result<(u8, bool)> {
        let compressed = if enable_lz4 {
            let comp = lz4_flex::block::compress(raw_block);
            // Solo usar LZ4 si ahorra al menos 4 KB reales (una página SSD)
            if comp.len() + SSD_SLOT_HEADER_SIZE + 4096 <= CACHE_BLOCK_SIZE as usize {
                Some(comp)
            } else {
                None
            }
        } else {
            None
        };

        let (payload, is_lz4): (&[u8], bool) = match &compressed {
            Some(c) => (c.as_slice(), true),
            None => (raw_block.as_slice(), false),
        };

        let payload_len = payload.len() as u32;
        let payload_crc = crc32(payload);
        let total_unaligned = SSD_SLOT_HEADER_SIZE + payload.len();
        let pages_4k = total_unaligned.div_ceil(4096);
        let padded_len = pages_4k * 4096;

        let mut io_buf = vec![0u8; padded_len];
        io_buf[0..4].copy_from_slice(&BLOCK_MAGIC);
        io_buf[4] = u8::from(is_lz4);
        io_buf[8..16].copy_from_slice(&key.file_hash.to_le_bytes());
        io_buf[16..24].copy_from_slice(&key.block_idx.to_le_bytes());
        io_buf[24..28].copy_from_slice(&payload_len.to_le_bytes());
        io_buf[28..32].copy_from_slice(&payload_crc.to_le_bytes());
        io_buf[SSD_SLOT_HEADER_SIZE..SSD_SLOT_HEADER_SIZE + payload.len()].copy_from_slice(payload);

        let file_off = self.layout.data_start_offset + (global_slot_idx as u64 * SSD_SLOT_STRIDE);
        write_exact_at(&self.file, file_off, &io_buf)?;

        // Si LZ4 ahorró espacio, liberar páginas sobrantes del slot en el archivo sparse NTFS
        let written_end = file_off + padded_len as u64;
        let slot_end = file_off + SSD_SLOT_STRIDE;
        if is_lz4 && slot_end > written_end {
            punch_sparse_hole(&self.file, written_end, slot_end);
        }

        Ok((pages_4k as u8, is_lz4))
    }

    /// Lee un bloque del SSD, verifica su identidad `(file_hash, block_idx)` + CRC32
    /// y descomprime LZ4 si aplica. Devuelve `Err` si el bloque está obsoleto tras un apagón.
    pub fn read_slot_full_verified(
        &self,
        global_slot_idx: usize,
        expected_key: BlockKey,
        stored_pages_4k: u8,
    ) -> io::Result<Box<[u8; CACHE_BLOCK_SIZE as usize]>> {
        let pages = (stored_pages_4k as usize).clamp(1, 17);
        let read_len = pages * 4096;
        let mut io_buf = vec![0u8; read_len];

        let file_off = self.layout.data_start_offset + (global_slot_idx as u64 * SSD_SLOT_STRIDE);
        read_exact_at(&self.file, file_off, &mut io_buf)?;

        if io_buf[0..4] != BLOCK_MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Magic de bloque inválido"));
        }
        let is_lz4 = io_buf[4] != 0;
        let file_hash = u64::from_le_bytes(io_buf[8..16].try_into().unwrap());
        let block_idx = u64::from_le_bytes(io_buf[16..24].try_into().unwrap());
        let payload_len = u32::from_le_bytes(io_buf[24..28].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(io_buf[28..32].try_into().unwrap());

        if file_hash != expected_key.file_hash || block_idx != expected_key.block_idx {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Slot desactualizado tras apagón (identidad no coincide)",
            ));
        }
        if SSD_SLOT_HEADER_SIZE + payload_len > io_buf.len()
            || payload_len > CACHE_BLOCK_SIZE as usize
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Longitud de bloque inválida"));
        }

        let payload = &io_buf[SSD_SLOT_HEADER_SIZE..SSD_SLOT_HEADER_SIZE + payload_len];
        if crc32(payload) != expected_crc {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "CRC32 de bloque corrupto"));
        }

        let mut out: Box<[u8; CACHE_BLOCK_SIZE as usize]> = vec![0u8; CACHE_BLOCK_SIZE as usize]
            .into_boxed_slice()
            .try_into()
            .expect("tamaño exacto de bloque");

        if is_lz4 {
            let dec_n = lz4_flex::block::decompress_into(payload, out.as_mut_slice()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Error descomprimiendo bloque LZ4")
            })?;
            if dec_n != CACHE_BLOCK_SIZE as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Tamaño descomprimido inesperado",
                ));
            }
        } else {
            if payload.len() != CACHE_BLOCK_SIZE as usize {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Bloque sin comprimir truncado"));
            }
            out.copy_from_slice(payload);
        }

        Ok(out)
    }

    /// Escritura atómica en el banco A/B alterno (usado tanto para checkpoints cada 5 min como para cierre CLEAN).
    pub fn persist_ab_snapshot(&self, slots: &[CacheSlot], clean_shutdown: bool) -> io::Result<u64> {
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let use_bank_b = (next_gen % 2) == 1;
        let (sb_off, meta_off) = if use_bank_b {
            (SUPERBLOCK_B_OFFSET, self.layout.meta_b_offset)
        } else {
            (SUPERBLOCK_A_OFFSET, self.layout.meta_a_offset)
        };

        let meta_bytes = slots_as_bytes(slots);
        write_exact_at(&self.file, meta_off, meta_bytes)?;
        self.file.sync_data()?;

        let mut sb = SuperblockHeader {
            magic: SUPERBLOCK_MAGIC,
            version: SUPERBLOCK_VERSION,
            state: if clean_shutdown {
                CACHE_STATE_CLEAN
            } else {
                CACHE_STATE_CHECKPOINT
            },
            block_size: CACHE_BLOCK_SIZE,
            slot_count: self.layout.slot_count,
            source_root_hash: self.source_root_hash,
            meta_offset: meta_off,
            data_start_offset: self.layout.data_start_offset,
            generation: next_gen,
            metadata_crc32: crc32(meta_bytes),
            header_crc32: 0,
        };
        write_exact_at(&self.file, sb_off, &sb.to_sector_bytes())?;
        self.file.sync_data()?;
        Ok(next_gen)
    }

    /// Invalida ambos superbloques A y B (usado por el botón "Vaciar caché ahora").
    pub fn reset_both_superblocks(&self) -> io::Result<()> {
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let mut dirty = SuperblockHeader {
            magic: SUPERBLOCK_MAGIC,
            version: SUPERBLOCK_VERSION,
            state: CACHE_STATE_DIRTY,
            block_size: CACHE_BLOCK_SIZE,
            slot_count: self.layout.slot_count,
            source_root_hash: self.source_root_hash,
            meta_offset: self.layout.meta_a_offset,
            data_start_offset: self.layout.data_start_offset,
            generation: next_gen,
            metadata_crc32: 0,
            header_crc32: 0,
        };
        let sector = dirty.to_sector_bytes();
        write_exact_at(&self.file, SUPERBLOCK_A_OFFSET, &sector)?;
        write_exact_at(&self.file, SUPERBLOCK_B_OFFSET, &sector)?;
        self.file.sync_data()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LookupOutcome, ShardedCache};

    #[test]
    fn ab_checkpoint_lz4_and_power_loss_stale_slot_rejection() {
        let tmp = std::env::temp_dir().join("rustcache_v4_test_ab_lz4.bin");
        let _ = std::fs::remove_file(&tmp);

        let size_bytes = 300 * 1024 * 1024; // ~2048 slots
        let root_hash = 0xCAFE_BABE_1234_5678;

        let key_a = BlockKey { file_hash: 101, block_idx: 2 };
        let key_b = BlockKey { file_hash: 202, block_idx: 9 };
        let mut block_a = [0u8; CACHE_BLOCK_SIZE as usize];
        for (i, b) in block_a.iter_mut().enumerate() {
            *b = ((i / 16) % 251) as u8; // Altamente comprimible con LZ4
        }
        let block_b = [0x99u8; CACHE_BLOCK_SIZE as usize];

        let slot_of_a;
        {
            let (store, slots) = SsdBackingStore::open_or_create(&tmp, size_bytes, root_hash).unwrap();
            assert!(!store.recovered_warm);

            let cache = ShardedCache::from_loaded_slots(slots, 0);
            let res = cache.try_acquire_promotion(key_a, true).unwrap();
            slot_of_a = res.global_slot_idx;

            let (pages_4k, compressed) = store.write_slot_block(slot_of_a, key_a, &block_a, true).unwrap();
            assert!(compressed, "El bloque repetitivo debió comprimirse con LZ4");
            assert!(pages_4k < 16, "LZ4 debió ahorrar páginas en SSD, usó {}", pages_4k);
            cache.commit_promotion(res, key_a, Some((pages_4k, compressed)), None);

            // Checkpoint A/B #1
            let exported = cache.export_all_slots();
            store.persist_ab_snapshot(&exported, false).unwrap();

            // Simular que después del checkpoint, ese mismo slot físico fue sobrescrito por otro archivo
            // y ocurrió un apagón ANTES del siguiente checkpoint:
            let _ = store.write_slot_block(slot_of_a, key_b, &block_b, true).unwrap();
        }

        // Al reabrir tras el apagón, recupera el checkpoint A/B #1, pero al leer key_a detecta
        // automáticamente el desajuste en la cabecera del bloque y evita servir datos de key_b!
        {
            let (store, slots) = SsdBackingStore::open_or_create(&tmp, size_bytes, root_hash).unwrap();
            assert!(store.recovered_warm);

            let cache = ShardedCache::from_loaded_slots(slots, 0);
            let mut dummy = [0u8; 16];
            match cache.lookup_l1_or_pin_l2(key_a, 0, &mut dummy) {
                LookupOutcome::L2Pinned(hit) => {
                    let read_res = store.read_slot_full_verified(
                        hit.global_slot_idx,
                        key_a,
                        hit.stored_pages_4k,
                    );
                    cache.unpin_global_slot(hit.global_slot_idx);
                    assert!(
                        read_res.is_err(),
                        "La cabecera autoverificable debió rechazar el slot sobrescrito tras apagón"
                    );
                }
                other => panic!("Esperado L2Pinned desde checkpoint, obtenido {:?}", other),
            }
        }

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn lz4_roundtrip_exact_bytes() {
        let tmp = std::env::temp_dir().join("rustcache_v4_test_lz4_exact.bin");
        let _ = std::fs::remove_file(&tmp);

        let (store, _) = SsdBackingStore::open_or_create(&tmp, 300 * 1024 * 1024, 777).unwrap();
        let key = BlockKey { file_hash: 55, block_idx: 1 };
        let mut original = [0u8; CACHE_BLOCK_SIZE as usize];
        for (i, b) in original.iter_mut().enumerate() {
            *b = ((i * 7) % 19) as u8;
        }
        let (pages, comp) = store.write_slot_block(0, key, &original, true).unwrap();
        assert!(comp);
        let decoded = store.read_slot_full_verified(0, key, pages).unwrap();
        assert_eq!(decoded.as_slice(), original.as_slice());

        let _ = std::fs::remove_file(&tmp);
    }
}
