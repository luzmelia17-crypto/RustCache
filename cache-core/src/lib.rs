pub mod ssd_store;

use std::collections::HashMap;
use std::sync::Mutex;

pub const CACHE_BLOCK_SIZE: u64 = 64 * 1024; // 64 KB lógicos por bloque
pub const SSD_SLOT_HEADER_SIZE: usize = 32;
pub const SSD_SLOT_STRIDE: u64 = 68 * 1024; // 68 KB físicos (alineado a 4 KB: 32 B header + hasta 64 KB)
pub const INVALID_SLOT: u32 = u32::MAX;
pub const NUM_SHARDS: usize = 16;

pub const SUPERBLOCK_MAGIC: [u8; 8] = *b"RSTWFS05";
pub const SUPERBLOCK_VERSION: u32 = 5;
pub const SUPERBLOCK_SECTOR_SIZE: usize = 4096;
pub const SUPERBLOCK_A_OFFSET: u64 = 0;
pub const SUPERBLOCK_B_OFFSET: u64 = 4096;
pub const META_A_OFFSET: u64 = 64 * 1024;

pub const CACHE_STATE_DIRTY: u32 = 0;
pub const CACHE_STATE_CLEAN: u32 = 1;
pub const CACHE_STATE_CHECKPOINT: u32 = 2;

pub const SLOT_EMPTY: u8 = 0;
pub const SLOT_VALID: u8 = 1;
pub const SLOT_PROMOTING: u8 = 2;

pub const FLAG_PINNED_GAME: u8 = 0x01;
pub const FLAG_LZ4_COMPRESSED: u8 = 0x02;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockKey {
    pub file_hash: u64,
    pub block_idx: u64,
}

impl BlockKey {
    #[inline]
    pub fn mix_hash(self) -> u64 {
        let mut h = self.file_hash ^ self.block_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= h >> 33;
        h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        h ^ (h >> 33)
    }

    #[inline]
    pub fn shard_index(self) -> usize {
        (self.mix_hash() as usize) & (NUM_SHARDS - 1)
    }
}

/// Slot exacto de 32 bytes: 1 millón de slots (~64 GB lógicos) = 32 MB de RAM.
/// `stored_pages_4k` indica cuántas páginas de 4 KB (1..=17) ocupa el bloque comprimido en el SSD.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CacheSlot {
    pub file_hash: u64,         // 0..8   Huella ruta + tamaño + última modificación
    pub block_idx: u64,         // 8..16  Índice de bloque lógico de 64 KB
    pub last_access_epoch: u32, // 16..20 Antigüedad + token de generación contra carreras
    pub hash_next: u32,         // 20..24 Encadenamiento intrusivo en tabla hash
    pub heat: u16,              // 24..26 Calor / frecuencia (juegos fijados llegan hasta 255)
    pub pin_count: u16,         // 26..28 (> 0 impide desalojo durante lectura SSD en vuelo)
    pub state: u8,              // 28..29 EMPTY / VALID / PROMOTING
    pub flags: u8,              // 29..30 FLAG_PINNED_GAME | FLAG_LZ4_COMPRESSED
    pub stored_pages_4k: u8,    // 30..31 Páginas de 4 KB reales en SSD (1..=17)
    pub _pad: u8,               // 31..32 Alineación estricta a 32 bytes
}

const _: () = assert!(std::mem::size_of::<CacheSlot>() == 32);

impl CacheSlot {
    pub const fn empty() -> Self {
        Self {
            file_hash: u64::MAX,
            block_idx: u64::MAX,
            last_access_epoch: 0,
            hash_next: INVALID_SLOT,
            heat: 0,
            pin_count: 0,
            state: SLOT_EMPTY,
            flags: 0,
            stored_pages_4k: 0,
            _pad: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct GameCacheStat {
    pub game_name: String,
    pub cached_mb: f32,
    pub hits: u64,
    pub misses: u64,
    pub is_pinned: bool,
    pub is_active_game: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CacheTelemetry {
    pub active: bool,
    pub auto_evicting: bool,
    pub promotions_enabled: bool,
    pub installer_guard_active: bool,
    pub silent_battery_active: bool,
    pub lz4_enabled: bool,
    pub active_game_name: Option<String>,
    pub ssd_temp_c: Option<i16>,
    pub ram_free_pct: f32,
    pub l1_used_mb: f32,
    pub l1_max_mb: f32,
    pub total_slots: u64,
    pub used_slots: u64,
    pub l1_hits: u64,
    pub l2_hits: u64,
    pub cache_misses: u64,
    pub rejected_one_hit: u64,
    pub evictions_count: u64,
    pub read_ahead_prefetched: u64,
    pub bytes_logical_promoted: u64,
    pub bytes_physical_written_ssd: u64,
    pub bytes_saved_from_hdd: u64,
    pub fast_mb_per_sec: f32,
    pub hdd_mb_per_sec: f32,
    pub checkpoint_count: u64,
    pub recovered_warm: bool,
    pub top_games: Vec<GameCacheStat>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuperblockHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub state: u32,
    pub block_size: u64,
    pub slot_count: u64,
    pub source_root_hash: u64,
    pub meta_offset: u64,
    pub data_start_offset: u64,
    pub generation: u64,
    pub metadata_crc32: u32,
    pub header_crc32: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlignedLayout {
    pub slot_count: u64,
    pub meta_bytes: u64,
    pub meta_a_offset: u64,
    pub meta_b_offset: u64,
    pub data_start_offset: u64,
    pub total_file_bytes: u64,
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Huella anti-obsolescencia: combina ruta normalizada + tamaño + última modificación.
pub fn compute_file_fingerprint(rel_path_lower: &str, file_size: u64, last_write_time: u64) -> u64 {
    let mut hash = fnv1a_64(rel_path_lower.as_bytes());
    for &b in &file_size.to_le_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    for &b in &last_write_time.to_le_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Calcula geometría A/B (dos tablas de metadatos + zona de datos con stride de 68 KB),
/// alineando todas las regiones a 64 KB y garantizando `slot_count % NUM_SHARDS == 0`.
pub const fn compute_aligned_layout(total_ssd_bytes: u64) -> AlignedLayout {
    const SLOT_SIZE: u64 = std::mem::size_of::<CacheSlot>() as u64;
    const SLOTS_PER_GROUP: u64 = 2048; // 2048 * 32 B = 64 KB por tabla
    const GROUP_TOTAL: u64 =
        (SLOTS_PER_GROUP * SLOT_SIZE * 2) + (SLOTS_PER_GROUP * SSD_SLOT_STRIDE);

    if total_ssd_bytes <= META_A_OFFSET + GROUP_TOTAL {
        return AlignedLayout {
            slot_count: 0,
            meta_bytes: 0,
            meta_a_offset: META_A_OFFSET,
            meta_b_offset: META_A_OFFSET,
            data_start_offset: META_A_OFFSET,
            total_file_bytes: META_A_OFFSET,
        };
    }

    let groups = (total_ssd_bytes - META_A_OFFSET) / GROUP_TOTAL;
    let slot_count = groups * SLOTS_PER_GROUP;
    let meta_bytes = slot_count * SLOT_SIZE;
    let meta_a_offset = META_A_OFFSET;
    let meta_b_offset = meta_a_offset + meta_bytes;
    let data_start_offset = meta_b_offset + meta_bytes;
    let total_file_bytes = data_start_offset + (slot_count * SSD_SLOT_STRIDE);

    AlignedLayout {
        slot_count,
        meta_bytes,
        meta_a_offset,
        meta_b_offset,
        data_start_offset,
        total_file_bytes,
    }
}

impl SuperblockHeader {
    pub fn to_sector_bytes(&mut self) -> [u8; SUPERBLOCK_SECTOR_SIZE] {
        let mut sector = [0u8; SUPERBLOCK_SECTOR_SIZE];
        sector[0..8].copy_from_slice(&self.magic);
        sector[8..12].copy_from_slice(&self.version.to_le_bytes());
        sector[12..16].copy_from_slice(&self.state.to_le_bytes());
        sector[16..24].copy_from_slice(&self.block_size.to_le_bytes());
        sector[24..32].copy_from_slice(&self.slot_count.to_le_bytes());
        sector[32..40].copy_from_slice(&self.source_root_hash.to_le_bytes());
        sector[40..48].copy_from_slice(&self.meta_offset.to_le_bytes());
        sector[48..56].copy_from_slice(&self.data_start_offset.to_le_bytes());
        sector[56..64].copy_from_slice(&self.generation.to_le_bytes());
        sector[64..68].copy_from_slice(&self.metadata_crc32.to_le_bytes());

        self.header_crc32 = crc32(&sector[0..68]);
        sector[68..72].copy_from_slice(&self.header_crc32.to_le_bytes());
        sector
    }

    pub fn from_sector_bytes(sector: &[u8; SUPERBLOCK_SECTOR_SIZE]) -> Option<Self> {
        let expected_crc = u32::from_le_bytes(sector[68..72].try_into().ok()?);
        if expected_crc != crc32(&sector[0..68]) {
            return None;
        }
        let magic: [u8; 8] = sector[0..8].try_into().ok()?;
        let version = u32::from_le_bytes(sector[8..12].try_into().ok()?);
        if magic != SUPERBLOCK_MAGIC || version != SUPERBLOCK_VERSION {
            return None;
        }
        Some(Self {
            magic,
            version,
            state: u32::from_le_bytes(sector[12..16].try_into().ok()?),
            block_size: u64::from_le_bytes(sector[16..24].try_into().ok()?),
            slot_count: u64::from_le_bytes(sector[24..32].try_into().ok()?),
            source_root_hash: u64::from_le_bytes(sector[32..40].try_into().ok()?),
            meta_offset: u64::from_le_bytes(sector[40..48].try_into().ok()?),
            data_start_offset: u64::from_le_bytes(sector[48..56].try_into().ok()?),
            generation: u64::from_le_bytes(sector[56..64].try_into().ok()?),
            metadata_crc32: u32::from_le_bytes(sector[64..68].try_into().ok()?),
            header_crc32: expected_crc,
        })
    }
}

/// Filtro de admisión de 2 golpes (Count-Min Sketch de 2 bits) por shard.
pub struct TwoHitSketch {
    words: Vec<u64>,
    mask: usize,
    ops_since_decay: u32,
    pub rejected_one_hit: u64,
}

impl TwoHitSketch {
    pub fn new(word_count_pow2: usize) -> Self {
        let count = word_count_pow2.max(64).next_power_of_two();
        Self {
            words: vec![0u64; count],
            mask: (count * 32) - 1,
            ops_since_decay: 0,
            rejected_one_hit: 0,
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> u8 {
        ((self.words[idx >> 5] >> ((idx & 31) * 2)) & 0b11) as u8
    }

    #[inline]
    fn inc(&mut self, idx: usize) {
        let w = idx >> 5;
        let shift = (idx & 31) * 2;
        let val = ((self.words[w] >> shift) & 0b11) as u8;
        if val < 3 {
            self.words[w] = (self.words[w] & !(0b11u64 << shift)) | (((val + 1) as u64) << shift);
        }
    }

    pub fn record_and_admit(&mut self, key: BlockKey) -> bool {
        self.ops_since_decay = self.ops_since_decay.wrapping_add(1);
        if self.ops_since_decay >= 32_768 {
            const LOW_BITS: u64 = 0x5555_5555_5555_5555;
            for w in &mut self.words {
                *w = (*w >> 1) & LOW_BITS;
            }
            self.ops_since_decay = 0;
        }
        let h = key.mix_hash();
        let h1 = (h as usize) & self.mask;
        let h2 = ((h.wrapping_mul(0xBF58_476D_1CE4_E5B9) >> 17) as usize) & self.mask;

        let seen = self.get(h1).min(self.get(h2));
        self.inc(h1);
        self.inc(h2);
        if seen >= 1 {
            true
        } else {
            self.rejected_one_hit += 1;
            false
        }
    }

    pub fn clear(&mut self) {
        self.words.fill(0);
        self.ops_since_decay = 0;
        self.rejected_one_hit = 0;
    }
}

/// Capa L1 elástica en RAM con desalojo garantizado.
struct RamEntry {
    key: BlockKey,
    heat: u8,
    epoch: u32,
    data: Box<[u8; CACHE_BLOCK_SIZE as usize]>,
}

pub struct RamL1Cache {
    entries: Vec<RamEntry>,
    index: HashMap<BlockKey, usize>,
    max_entries: usize,
    clock_hand: usize,
    epoch: u32,
    pub l1_hits: u64,
}

impl RamL1Cache {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            entries: Vec::new(),
            index: HashMap::new(),
            max_entries: (max_bytes / CACHE_BLOCK_SIZE) as usize,
            clock_hand: 0,
            epoch: 1,
            l1_hits: 0,
        }
    }

    pub fn used_bytes(&self) -> u64 {
        (self.entries.len() as u64) * CACHE_BLOCK_SIZE
    }

    pub fn max_bytes(&self) -> u64 {
        (self.max_entries as u64) * CACHE_BLOCK_SIZE
    }

    pub fn contains(&self, key: BlockKey) -> bool {
        self.index.contains_key(&key)
    }

    pub fn set_max_bytes(&mut self, max_bytes: u64) {
        self.max_entries = (max_bytes / CACHE_BLOCK_SIZE) as usize;
        if self.entries.len() > self.max_entries {
            while self.entries.len() > self.max_entries {
                if let Some(removed) = self.entries.pop() {
                    self.index.remove(&removed.key);
                }
            }
            self.entries.shrink_to_fit();
            self.clock_hand = 0;
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.index.clear();
        self.clock_hand = 0;
    }

    pub fn read_slice(&mut self, key: BlockKey, off: usize, dst: &mut [u8]) -> bool {
        if off + dst.len() > CACHE_BLOCK_SIZE as usize {
            return false;
        }
        if let Some(&pos) = self.index.get(&key) {
            self.epoch = self.epoch.wrapping_add(1);
            let e = &mut self.entries[pos];
            e.heat = e.heat.saturating_add(1).min(8);
            e.epoch = self.epoch;
            dst.copy_from_slice(&e.data[off..off + dst.len()]);
            self.l1_hits += 1;
            return true;
        }
        false
    }

    pub fn insert(&mut self, key: BlockKey, data: Box<[u8; CACHE_BLOCK_SIZE as usize]>) {
        if self.max_entries == 0 {
            return;
        }
        self.epoch = self.epoch.wrapping_add(1);

        if let Some(&pos) = self.index.get(&key) {
            self.entries[pos].data = data;
            self.entries[pos].heat = self.entries[pos].heat.saturating_add(1).min(8);
            self.entries[pos].epoch = self.epoch;
            return;
        }
        if self.entries.len() < self.max_entries {
            let pos = self.entries.len();
            self.entries.push(RamEntry {
                key,
                heat: 2,
                epoch: self.epoch,
                data,
            });
            self.index.insert(key, pos);
            return;
        }

        let len = self.entries.len();
        let max_scan = len.min(256);
        let mut fallback: Option<(usize, u8, u32)> = None;

        for _ in 0..max_scan {
            let pos = self.clock_hand % len;
            self.clock_hand = (pos + 1) % len;

            if self.entries[pos].heat == 0 {
                let old_key = self.entries[pos].key;
                self.index.remove(&old_key);
                self.entries[pos] = RamEntry {
                    key,
                    heat: 2,
                    epoch: self.epoch,
                    data,
                };
                self.index.insert(key, pos);
                return;
            }

            self.entries[pos].heat >>= 1;
            let h = self.entries[pos].heat;
            let age = self.epoch.wrapping_sub(self.entries[pos].epoch);
            let is_better = match fallback {
                None => true,
                Some((_, best_h, best_age)) => h < best_h || (h == best_h && age > best_age),
            };
            if is_better {
                fallback = Some((pos, h, age));
            }
        }

        let victim = fallback.map(|(p, _, _)| p).unwrap_or(0);
        let old_key = self.entries[victim].key;
        self.index.remove(&old_key);
        self.entries[victim] = RamEntry {
            key,
            heat: 2,
            epoch: self.epoch,
            data,
        };
        self.index.insert(key, victim);
    }

    pub fn invalidate_block(&mut self, key: BlockKey) {
        if let Some(pos) = self.index.remove(&key) {
            let last_idx = self.entries.len() - 1;
            self.entries.swap_remove(pos);
            if pos < last_idx {
                let moved_key = self.entries[pos].key;
                self.index.insert(moved_key, pos);
            }
            self.clock_hand = 0;
        }
    }

    pub fn invalidate_file(&mut self, file_hash: u64) {
        let keys: Vec<BlockKey> = self
            .entries
            .iter()
            .filter(|e| e.key.file_hash == file_hash)
            .map(|e| e.key)
            .collect();
        for k in keys {
            self.invalidate_block(k);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PromotionReservation {
    pub global_slot_idx: usize,
    pub job_epoch: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct PinnedL2Hit {
    pub global_slot_idx: usize,
    pub stored_pages_4k: u8,
}

/// Un shard independiente con asignación INTERCALADA (`global_slot = local_idx * NUM_SHARDS + shard_id`)
/// para crecer secuencialmente desde el principio de `rustcache.bin` (cero relleno de ceros en NTFS).
pub struct CacheShard {
    pub shard_id: usize,
    pub slots: Vec<CacheSlot>,
    pub admission: TwoHitSketch,
    pub l1: RamL1Cache,
    buckets: Vec<u32>,
    bucket_mask: usize,
    file_slots: HashMap<u64, Vec<u32>>,
    free_cursor: usize,
    clock_hand: usize,
    access_epoch: u32,

    pub used_slots: u64,
    pub l2_hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub bytes_logical_promoted: u64,
    pub bytes_physical_written_ssd: u64,
}

impl CacheShard {
    pub fn new(shard_id: usize, slot_count: usize, l1_max_bytes: u64) -> Self {
        let bucket_len = slot_count.max(16).next_power_of_two();
        Self {
            shard_id,
            slots: vec![CacheSlot::empty(); slot_count],
            admission: TwoHitSketch::new(1024),
            l1: RamL1Cache::new(l1_max_bytes),
            buckets: vec![INVALID_SLOT; bucket_len],
            bucket_mask: bucket_len - 1,
            file_slots: HashMap::new(),
            free_cursor: 0,
            clock_hand: 0,
            access_epoch: 1,
            used_slots: 0,
            l2_hits: 0,
            misses: 0,
            evictions: 0,
            bytes_logical_promoted: 0,
            bytes_physical_written_ssd: 0,
        }
    }

    #[inline]
    fn to_global_slot(&self, local_idx: usize) -> usize {
        local_idx * NUM_SHARDS + self.shard_id
    }

    pub fn rebuild_hash_from_slots(&mut self) {
        self.buckets.fill(INVALID_SLOT);
        self.file_slots.clear();
        self.used_slots = 0;
        self.free_cursor = 0;
        for idx in 0..self.slots.len() {
            if self.slots[idx].state == SLOT_VALID && self.slots[idx].stored_pages_4k > 0 {
                self.slots[idx].pin_count = 0;
                let key = BlockKey {
                    file_hash: self.slots[idx].file_hash,
                    block_idx: self.slots[idx].block_idx,
                };
                self.link_slot(idx, key);
                self.used_slots += 1;
                self.free_cursor = idx + 1;
            } else {
                self.slots[idx] = CacheSlot::empty();
            }
        }
    }

    pub fn active_pins(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.pin_count > 0 || s.state == SLOT_PROMOTING)
            .count()
    }

    pub fn clear_all(&mut self) {
        self.slots.fill(CacheSlot::empty());
        self.buckets.fill(INVALID_SLOT);
        self.file_slots.clear();
        self.admission.clear();
        self.l1.clear();
        self.free_cursor = 0;
        self.clock_hand = 0;
        self.used_slots = 0;
    }

    #[inline]
    fn bucket_for(&self, key: BlockKey) -> usize {
        ((key.mix_hash() >> 4) as usize) & self.bucket_mask
    }

    fn link_slot(&mut self, slot_idx: usize, key: BlockKey) {
        let b = self.bucket_for(key);
        self.slots[slot_idx].hash_next = self.buckets[b];
        self.buckets[b] = slot_idx as u32;
        self.file_slots
            .entry(key.file_hash)
            .or_default()
            .push(slot_idx as u32);
    }

    fn unlink_slot(&mut self, slot_idx: usize, key: BlockKey) {
        let b = self.bucket_for(key);
        let mut curr = self.buckets[b];
        let mut prev = INVALID_SLOT;
        while curr != INVALID_SLOT {
            let idx = curr as usize;
            let next = self.slots[idx].hash_next;
            if idx == slot_idx {
                if prev == INVALID_SLOT {
                    self.buckets[b] = next;
                } else {
                    self.slots[prev as usize].hash_next = next;
                }
                self.slots[idx].hash_next = INVALID_SLOT;
                break;
            }
            prev = curr;
            curr = next;
        }
        if let Some(list) = self.file_slots.get_mut(&key.file_hash) {
            if let Some(pos) = list.iter().position(|&s| s == slot_idx as u32) {
                list.swap_remove(pos);
            }
            if list.is_empty() {
                self.file_slots.remove(&key.file_hash);
            }
        }
    }

    pub fn lookup_and_pin_l2(&mut self, key: BlockKey, count_miss: bool) -> Option<PinnedL2Hit> {
        let b = self.bucket_for(key);
        let mut curr = self.buckets[b];
        while curr != INVALID_SLOT {
            let idx = curr as usize;
            let slot = &mut self.slots[idx];
            if slot.file_hash == key.file_hash
                && slot.block_idx == key.block_idx
                && slot.state == SLOT_VALID
            {
                if slot.pin_count == u16::MAX {
                    return None;
                }
                self.access_epoch = self.access_epoch.wrapping_add(1);
                slot.last_access_epoch = self.access_epoch;
                let max_heat = if (slot.flags & FLAG_PINNED_GAME) != 0 { 255 } else { 64 };
                slot.heat = slot.heat.saturating_add(2).min(max_heat);
                slot.pin_count += 1;
                let pages = slot.stored_pages_4k.max(1);
                self.l2_hits += 1;
                return Some(PinnedL2Hit {
                    global_slot_idx: self.to_global_slot(idx),
                    stored_pages_4k: pages,
                });
            }
            curr = slot.hash_next;
        }
        if count_miss {
            self.misses += 1;
        }
        None
    }

    pub fn unpin_local(&mut self, local_idx: usize) {
        if let Some(s) = self.slots.get_mut(local_idx) {
            s.pin_count = s.pin_count.saturating_sub(1);
        }
    }

    pub fn try_acquire_slot_for_promotion(
        &mut self,
        key: BlockKey,
        pinned_game: bool,
    ) -> Option<PromotionReservation> {
        if self.slots.is_empty() {
            return None;
        }
        if !pinned_game && !self.admission.record_and_admit(key) {
            return None;
        }

        let b = self.bucket_for(key);
        let mut curr = self.buckets[b];
        while curr != INVALID_SLOT {
            let s = &self.slots[curr as usize];
            if s.file_hash == key.file_hash && s.block_idx == key.block_idx && s.state != SLOT_EMPTY {
                return None;
            }
            curr = s.hash_next;
        }

        // Fase 1: Llenado secuencial intercalado desde el inicio del archivo
        while self.free_cursor < self.slots.len() {
            let idx = self.free_cursor;
            self.free_cursor += 1;
            if self.slots[idx].state == SLOT_EMPTY {
                let epoch = self.prepare_promoting_slot(idx, key, pinned_game);
                self.used_slots += 1;
                return Some(PromotionReservation {
                    global_slot_idx: self.to_global_slot(idx),
                    job_epoch: epoch,
                });
            }
        }

        // Fase 2: Auto-reciclaje CLOCK-LFU respetando pin_count y prioridad de juegos fijados
        let total = self.slots.len();
        let max_scan = total.min(1024);
        let mut fallback_oldest: Option<(usize, u8, u32)> = None;

        for _ in 0..max_scan {
            let idx = self.clock_hand;
            self.clock_hand = (self.clock_hand + 1) % total;

            let slot = &mut self.slots[idx];
            if slot.state == SLOT_PROMOTING || slot.pin_count > 0 {
                continue;
            }
            if slot.state == SLOT_EMPTY {
                let epoch = self.prepare_promoting_slot(idx, key, pinned_game);
                self.used_slots += 1;
                return Some(PromotionReservation {
                    global_slot_idx: self.to_global_slot(idx),
                    job_epoch: epoch,
                });
            }

            let is_pinned = (slot.flags & FLAG_PINNED_GAME) != 0;
            let age = self.access_epoch.wrapping_sub(slot.last_access_epoch);

            if slot.heat == 0 {
                let old_key = BlockKey {
                    file_hash: slot.file_hash,
                    block_idx: slot.block_idx,
                };
                self.unlink_slot(idx, old_key);
                let epoch = self.prepare_promoting_slot(idx, key, pinned_game);
                self.evictions += 1;
                return Some(PromotionReservation {
                    global_slot_idx: self.to_global_slot(idx),
                    job_epoch: epoch,
                });
            }

            if is_pinned {
                slot.heat = slot.heat.saturating_sub(1);
            } else {
                slot.heat >>= 1;
            }

            let tier = u8::from(is_pinned);
            let better = match fallback_oldest {
                None => true,
                Some((_, best_tier, best_age)) => {
                    tier < best_tier || (tier == best_tier && age > best_age)
                }
            };
            if better {
                fallback_oldest = Some((idx, tier, age));
            }
        }

        if let Some((victim_idx, _, _)) = fallback_oldest {
            let old_key = BlockKey {
                file_hash: self.slots[victim_idx].file_hash,
                block_idx: self.slots[victim_idx].block_idx,
            };
            self.unlink_slot(victim_idx, old_key);
            let epoch = self.prepare_promoting_slot(victim_idx, key, pinned_game);
            self.evictions += 1;
            return Some(PromotionReservation {
                global_slot_idx: self.to_global_slot(victim_idx),
                job_epoch: epoch,
            });
        }
        None
    }

    fn prepare_promoting_slot(&mut self, slot_idx: usize, key: BlockKey, pinned_game: bool) -> u32 {
        self.access_epoch = self.access_epoch.wrapping_add(1);
        let epoch = self.access_epoch;
        self.slots[slot_idx] = CacheSlot {
            file_hash: key.file_hash,
            block_idx: key.block_idx,
            last_access_epoch: epoch,
            hash_next: INVALID_SLOT,
            heat: if pinned_game { 32 } else { 2 },
            pin_count: 0,
            state: SLOT_PROMOTING,
            flags: if pinned_game { FLAG_PINNED_GAME } else { 0 },
            stored_pages_4k: 0,
            _pad: 0,
        };
        self.link_slot(slot_idx, key);
        epoch
    }

    pub fn commit_promotion_local(
        &mut self,
        local_idx: usize,
        key: BlockKey,
        job_epoch: u32,
        written: Option<(u8, bool)>, // (pages_4k, compressed)
    ) -> bool {
        let Some(slot) = self.slots.get_mut(local_idx) else {
            return false;
        };
        if slot.state != SLOT_PROMOTING
            || slot.file_hash != key.file_hash
            || slot.block_idx != key.block_idx
            || slot.last_access_epoch != job_epoch
        {
            return false;
        }

        if let Some((pages_4k, compressed)) = written {
            slot.state = SLOT_VALID;
            slot.stored_pages_4k = pages_4k;
            if compressed {
                slot.flags |= FLAG_LZ4_COMPRESSED;
            }
            self.bytes_logical_promoted += CACHE_BLOCK_SIZE;
            self.bytes_physical_written_ssd += (pages_4k as u64) * 4096;
            true
        } else {
            self.unlink_slot(local_idx, key);
            self.slots[local_idx] = CacheSlot::empty();
            self.used_slots = self.used_slots.saturating_sub(1);
            false
        }
    }

    pub fn invalidate_block(&mut self, key: BlockKey) {
        self.l1.invalidate_block(key);
        let b = self.bucket_for(key);
        let mut curr = self.buckets[b];
        while curr != INVALID_SLOT {
            let idx = curr as usize;
            let next = self.slots[idx].hash_next;
            if self.slots[idx].file_hash == key.file_hash && self.slots[idx].block_idx == key.block_idx {
                self.unlink_slot(idx, key);
                self.slots[idx] = CacheSlot::empty();
                self.used_slots = self.used_slots.saturating_sub(1);
                return;
            }
            curr = next;
        }
    }

    pub fn invalidate_entire_file(&mut self, file_hash: u64) {
        self.l1.invalidate_file(file_hash);
        if let Some(slot_indices) = self.file_slots.remove(&file_hash) {
            for s in slot_indices {
                let idx = s as usize;
                if idx < self.slots.len()
                    && self.slots[idx].state != SLOT_EMPTY
                    && self.slots[idx].file_hash == file_hash
                {
                    let key = BlockKey {
                        file_hash,
                        block_idx: self.slots[idx].block_idx,
                    };
                    let b = self.bucket_for(key);
                    let mut curr = self.buckets[b];
                    let mut prev = INVALID_SLOT;
                    while curr != INVALID_SLOT {
                        let c_idx = curr as usize;
                        let next = self.slots[c_idx].hash_next;
                        if c_idx == idx {
                            if prev == INVALID_SLOT {
                                self.buckets[b] = next;
                            } else {
                                self.slots[prev as usize].hash_next = next;
                            }
                            break;
                        }
                        prev = curr;
                        curr = next;
                    }
                    self.slots[idx] = CacheSlot::empty();
                    self.used_slots = self.used_slots.saturating_sub(1);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum LookupOutcome {
    L1Hit,
    L2Pinned(PinnedL2Hit),
    Miss,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ShardedStats {
    pub total_slots: u64,
    pub used_slots: u64,
    pub l1_hits: u64,
    pub l2_hits: u64,
    pub misses: u64,
    pub rejected_one_hit: u64,
    pub evictions: u64,
    pub bytes_logical_promoted: u64,
    pub bytes_physical_written_ssd: u64,
    pub l1_used_bytes: u64,
    pub l1_max_bytes: u64,
}

/// Motor fragmentado en 16 shards intercalados para máxima concurrencia y crecimiento secuencial.
pub struct ShardedCache {
    shards: Vec<Mutex<CacheShard>>,
    slots_per_shard: usize,
    total_slots: usize,
}

impl ShardedCache {
    pub fn new(total_slots: usize, l1_max_bytes: u64) -> Self {
        let slots_per_shard = total_slots / NUM_SHARDS;
        let l1_per_shard = l1_max_bytes / NUM_SHARDS as u64;
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for id in 0..NUM_SHARDS {
            shards.push(Mutex::new(CacheShard::new(id, slots_per_shard, l1_per_shard)));
        }
        Self {
            shards,
            slots_per_shard,
            total_slots: slots_per_shard * NUM_SHARDS,
        }
    }

    /// Reconstruye los 16 shards desde el orden global intercalado guardado en disco.
    pub fn from_loaded_slots(loaded: Vec<CacheSlot>, l1_max_bytes: u64) -> Self {
        let total = loaded.len();
        let cache = Self::new(total, l1_max_bytes);
        if cache.slots_per_shard > 0 {
            for (id, shard_mtx) in cache.shards.iter().enumerate() {
                let mut shard = shard_mtx.lock().unwrap();
                for local_idx in 0..cache.slots_per_shard {
                    let g = local_idx * NUM_SHARDS + id;
                    shard.slots[local_idx] = loaded[g];
                }
                shard.rebuild_hash_from_slots();
            }
        }
        cache
    }

    /// Exporta todos los slots en orden global intercalado para persistencia A/B.
    pub fn export_all_slots(&self) -> Vec<CacheSlot> {
        let mut out = vec![CacheSlot::empty(); self.total_slots];
        for (id, shard_mtx) in self.shards.iter().enumerate() {
            let shard = shard_mtx.lock().unwrap();
            for (local_idx, slot) in shard.slots.iter().enumerate() {
                let g = local_idx * NUM_SHARDS + id;
                let mut clean_slot = *slot;
                clean_slot.pin_count = 0;
                if clean_slot.state == SLOT_PROMOTING {
                    clean_slot = CacheSlot::empty();
                }
                out[g] = clean_slot;
            }
        }
        out
    }

    pub fn total_slots(&self) -> usize {
        self.total_slots
    }

    pub fn active_pins_total(&self) -> usize {
        self.shards
            .iter()
            .map(|m| m.lock().unwrap().active_pins())
            .sum()
    }

    pub fn lookup_l1_or_pin_l2(
        &self,
        key: BlockKey,
        off_in_blk: usize,
        dst: &mut [u8],
    ) -> LookupOutcome {
        let mut shard = self.shards[key.shard_index()].lock().unwrap();
        if shard.l1.read_slice(key, off_in_blk, dst) {
            return LookupOutcome::L1Hit;
        }
        if let Some(hit) = shard.lookup_and_pin_l2(key, true) {
            return LookupOutcome::L2Pinned(hit);
        }
        LookupOutcome::Miss
    }

    /// Usado por Read-Ahead para comprobar si el bloque ya vive en L2 SSD antes de tocar el HDD.
    pub fn lookup_l2_for_read_ahead(&self, key: BlockKey) -> Option<PinnedL2Hit> {
        let mut shard = self.shards[key.shard_index()].lock().unwrap();
        if shard.l1.contains(key) {
            return None;
        }
        shard.lookup_and_pin_l2(key, false)
    }

    pub fn unpin_global_slot(&self, global_slot_idx: usize) {
        if self.slots_per_shard == 0 {
            return;
        }
        let shard_id = global_slot_idx % NUM_SHARDS;
        let local_idx = global_slot_idx / NUM_SHARDS;
        if let Some(mtx) = self.shards.get(shard_id) {
            mtx.lock().unwrap().unpin_local(local_idx);
        }
    }

    pub fn try_acquire_promotion(
        &self,
        key: BlockKey,
        pinned_game: bool,
    ) -> Option<PromotionReservation> {
        let mut shard = self.shards[key.shard_index()].lock().unwrap();
        shard.try_acquire_slot_for_promotion(key, pinned_game)
    }

    pub fn commit_promotion(
        &self,
        res: PromotionReservation,
        key: BlockKey,
        written: Option<(u8, bool)>,
        l1_data: Option<Box<[u8; CACHE_BLOCK_SIZE as usize]>>,
    ) {
        if self.slots_per_shard == 0 {
            return;
        }
        let shard_id = res.global_slot_idx % NUM_SHARDS;
        let local_idx = res.global_slot_idx / NUM_SHARDS;
        if let Some(mtx) = self.shards.get(shard_id) {
            let mut shard = mtx.lock().unwrap();
            let committed = shard.commit_promotion_local(local_idx, key, res.job_epoch, written);
            if committed {
                if let Some(data) = l1_data {
                    shard.l1.insert(key, data);
                }
            }
        }
    }

    pub fn insert_read_ahead_l1(&self, key: BlockKey, data: Box<[u8; CACHE_BLOCK_SIZE as usize]>) {
        let mut shard = self.shards[key.shard_index()].lock().unwrap();
        if !shard.l1.contains(key) {
            shard.l1.insert(key, data);
        }
    }

    pub fn contains_in_l1(&self, key: BlockKey) -> bool {
        self.shards[key.shard_index()].lock().unwrap().l1.contains(key)
    }

    pub fn invalidate_block(&self, key: BlockKey) {
        self.shards[key.shard_index()]
            .lock()
            .unwrap()
            .invalidate_block(key);
    }

    pub fn invalidate_range(&self, file_hash: u64, start_offset: u64, length: u64) {
        if length == 0 {
            return;
        }
        let first = start_offset / CACHE_BLOCK_SIZE;
        let last = (start_offset + length - 1) / CACHE_BLOCK_SIZE;
        for blk in first..=last {
            let key = BlockKey {
                file_hash,
                block_idx: blk,
            };
            self.shards[key.shard_index()]
                .lock()
                .unwrap()
                .invalidate_block(key);
        }
    }

    pub fn invalidate_entire_file(&self, file_hash: u64) {
        for mtx in &self.shards {
            mtx.lock().unwrap().invalidate_entire_file(file_hash);
        }
    }

    pub fn set_l1_max_bytes(&self, total_max_bytes: u64) {
        let per_shard = total_max_bytes / NUM_SHARDS as u64;
        for mtx in &self.shards {
            mtx.lock().unwrap().l1.set_max_bytes(per_shard);
        }
    }

    pub fn clear_all(&self) {
        for mtx in &self.shards {
            mtx.lock().unwrap().clear_all();
        }
    }

    pub fn aggregate_stats(&self) -> ShardedStats {
        let mut st = ShardedStats {
            total_slots: self.total_slots as u64,
            ..Default::default()
        };
        for mtx in &self.shards {
            let s = mtx.lock().unwrap();
            st.used_slots += s.used_slots;
            st.l1_hits += s.l1.l1_hits;
            st.l2_hits += s.l2_hits;
            st.misses += s.misses;
            st.rejected_one_hit += s.admission.rejected_one_hit;
            st.evictions += s.evictions;
            st.bytes_logical_promoted += s.bytes_logical_promoted;
            st.bytes_physical_written_ssd += s.bytes_physical_written_ssd;
            st.l1_used_bytes += s.l1.used_bytes();
            st.l1_max_bytes += s.l1.max_bytes();
        }
        st
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaved_shards_grow_from_slot_zero() {
        let cache = ShardedCache::new(2048, 0);
        let mut allocated = Vec::new();
        for f in 0..32u64 {
            let k = BlockKey { file_hash: f, block_idx: 0 };
            let r = cache.try_acquire_promotion(k, true).unwrap();
            allocated.push(r.global_slot_idx);
            cache.commit_promotion(r, k, Some((8, true)), None);
        }
        // Ningún shard debe saltar al final del archivo: todos deben estar en los primeros 64 slots
        assert!(allocated.iter().all(|&s| s < 64), "Slots no intercalados: {:?}", allocated);
    }

    #[test]
    fn superblock_v5_roundtrip_and_corruption_detection() {
        let layout = compute_aligned_layout(16 * 1024 * 1024 * 1024);
        assert!(layout.slot_count > 0);
        assert_eq!(layout.slot_count as usize % NUM_SHARDS, 0);
        assert_eq!(layout.data_start_offset % (64 * 1024), 0);

        let mut sb = SuperblockHeader {
            magic: SUPERBLOCK_MAGIC,
            version: SUPERBLOCK_VERSION,
            state: CACHE_STATE_CLEAN,
            block_size: CACHE_BLOCK_SIZE,
            slot_count: layout.slot_count,
            source_root_hash: fnv1a_64(b"d:\\juegos"),
            meta_offset: layout.meta_b_offset,
            data_start_offset: layout.data_start_offset,
            generation: 12,
            metadata_crc32: 0xDEAD_BEEF,
            header_crc32: 0,
        };
        let mut sec = sb.to_sector_bytes();
        assert_eq!(SuperblockHeader::from_sector_bytes(&sec), Some(sb));
        sec[31] ^= 0x02;
        assert!(SuperblockHeader::from_sector_bytes(&sec).is_none());
    }

    #[test]
    fn commit_promotion_rejects_stale_epoch_after_concurrent_write() {
        let cache = ShardedCache::new(64, 0);
        let k = BlockKey { file_hash: 99, block_idx: 5 };
        assert!(cache.try_acquire_promotion(k, false).is_none());
        let res = cache.try_acquire_promotion(k, false).unwrap();

        cache.invalidate_range(99, 5 * CACHE_BLOCK_SIZE, 4096);
        cache.commit_promotion(res, k, Some((10, true)), None);

        let st = cache.aggregate_stats();
        assert_eq!(st.used_slots, 0);
        assert_eq!(st.bytes_logical_promoted, 0);
    }

    #[test]
    fn multithreaded_stress_sharded_cache() {
        use std::sync::Arc;
        use std::thread;

        let cache = Arc::new(ShardedCache::new(256, 4 * 1024 * 1024));
        let mut handles = Vec::new();
        for t in 0..8u64 {
            let c = Arc::clone(&cache);
            handles.push(thread::spawn(move || {
                for i in 0..500u64 {
                    let k = BlockKey { file_hash: t % 3, block_idx: i % 80 };
                    let mut buf = [0u8; 32];
                    match c.lookup_l1_or_pin_l2(k, 0, &mut buf) {
                        LookupOutcome::L1Hit => {}
                        LookupOutcome::L2Pinned(hit) => c.unpin_global_slot(hit.global_slot_idx),
                        LookupOutcome::Miss => {
                            if let Some(res) = c.try_acquire_promotion(k, t == 0) {
                                c.commit_promotion(res, k, Some((8, true)), None);
                            }
                        }
                    }
                    if i % 97 == 0 {
                        c.invalidate_block(k);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(cache.active_pins_total(), 0);
    }
}
