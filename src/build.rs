//! Assemble a `.mota` container from a firmware image.
//!
//! Full images are 100% Rust. A **delta** (`--base`) diffs the base against the target with detools (see
//! [`crate::delta`] — a dev-only dependency until a pure-Rust encoder lands): the container is identical
//! except the payload is the detools patch, `codec_id` marks the patch type, and `base_hash` pins the
//! image the delta must be applied to.

use crate::crypto::{ed25519_public_from_seed, ed25519_sign, sha256};
use crate::encode::PatchType;
use crate::endf::{
    ensure_endf, has_endf, parse_ident, parse_nrf52_layout, target_id_for_env, version_str,
    Nrf52Layout,
};
use crate::format::*;
use crate::merkle;
use anyhow::{bail, ensure, Context, Result};

pub struct BuildOpts {
    pub fw: Vec<u8>,
    pub base: Option<Vec<u8>>,
    pub patch_type: PatchType, // delta layout; used iff base.is_some()
    /// Explicit in-place apply window. `None` derives it from authenticated nRF52 layout records, with
    /// the conservative legacy fallback only when either image predates that record.
    pub inplace_memory: Option<u32>,
    pub segment_size: u32, // in-place segment; used iff patch_type == InPlace
    pub target_id: Option<u32>, // overrides the EndF identity
    pub fw_version: Option<u32>, // overrides the EndF identity
    pub hw_id: Option<String>, // overrides the EndF identity
    pub sign_seed: Option<[u8; 32]>,
    pub block_size: u32,
    pub force: bool,
}

pub struct Built {
    pub bytes: Vec<u8>,
    pub suggested_name: String,
    pub manifest: Manifest,
    /// Actual detools in-place memory encoded in the payload (`None` for full/sequential packages).
    pub inplace_memory: Option<u32>,
    /// Maximum complete container, including its metadata, for this internal workspace.
    pub staging_capacity: Option<u32>,
}

#[derive(Clone, Copy)]
struct InplacePlan {
    memory: u32,
    minimum_workspace: bool,
    /// The running/base firmware determines where this update will be staged and applied.
    base_layout: Option<Nrf52Layout>,
    /// True only when neither authenticated layout pair nor an explicit override was available.
    legacy_auto: bool,
}

struct DeltaBuilt {
    codec: Codec,
    payload: Vec<u8>,
    base_hash: [u8; 8],
    inplace: Option<InplacePlan>,
}

pub fn build(o: &BuildOpts) -> Result<Built> {
    build_with_settings_spill(o, 0)
}

/// An optional live "ota ram" estimate. This changes the fit check only.
/// The receiver must verify its own allocation before using any free pages.
pub fn build_with_settings_spill(o: &BuildOpts, spill: u32) -> Result<Built> {
    build_with_staging(o, spill, None)
}

/// An adaptive RAK image describes the internal fallback even when a live
/// receiver selected external flash. Only the container changes location.
/// Application and patch workspace bounds still come from plan_inplace.
pub fn build_with_staging(o: &BuildOpts, spill: u32, rak_qspi_kib: Option<u32>) -> Result<Built> {
    build_with_staging_limits(o, spill, 0, rak_qspi_kib)
}

// The app address and mOTALay1 alone cannot identify the resident profile.
// Only a live estimate can make either profile's pages available for staging.
const GP24_SPILL: u32 = NRF52_APP_BASE_S140_V6 - 0xE000;
const GP37_SPILL: u32 = NRF52_APP_BASE_S140_V6 - 0x1000;
const PACKED_SPILL: u32 = 12 * NRF52_INPLACE_SEGMENT;
const LOW_RAM: u32 = 5 * NRF52_INPLACE_SEGMENT;
const PACKED_RAM: u32 = PACKED_SPILL + LOW_RAM;
const ZEPHYR_RAM: u32 = GP24_SPILL + LOW_RAM;
const LOAN_RAM: u32 = GP37_SPILL + LOW_RAM;
const GP38_SPILL: u32 = NRF52_APP_BASE_S140_V7 - 0x1000;
const LOAN_RAM_V7: u32 = GP38_SPILL + LOW_RAM;
const GP_APP_LIMIT: usize = (0xD4000 - NRF52_APP_BASE_S140_V6) as usize;

struct GpProfile {
    hw: &'static str,
    marker: &'static [u8; 8],
    max_spill: u32,
    sd06: bool,
}

fn gp_profile(target: u32) -> Option<GpProfile> {
    let (hw, marker, max_spill) = match target {
        0x5A34_0100 => ("RAK_3401", b"MCRFSD24", GP24_SPILL),
        0x5A00_9600 => ("Heltec_t096", b"MCRFSD24", GP24_SPILL),
        0x5A34_0110 => ("RAK_3401", b"MCRFSD37", GP37_SPILL),
        0x5A00_9610 => ("Heltec_t096", b"MCRFSD37", GP37_SPILL),
        0x5A05_6210 => ("GAT562_30S_Mesh_Kit", b"MCRFSD37", GP37_SPILL),
        0x5A00_0210 => ("Heltec_tower_v2", b"MCRFSD37", GP37_SPILL),
        0x5A05_6220 => ("GAT562_30S_Mesh_Kit", b"MCRFSD37", GP37_SPILL),
        0x5A10_0120 => ("Mesh_pocket", b"MCRFSD37", GP37_SPILL),
        0x5A00_0220 => ("Heltec_tower_v2", b"MCRFSD37", GP37_SPILL),
        0x5A00_9620 => ("Heltec_t096", b"MCRFSD37", GP37_SPILL),
        0x5A00_0120 => ("Heltec_t1", b"MCRFSD37", GP37_SPILL),
        0x5A01_1420 => ("Heltec_t114", b"MCRFSD37", GP37_SPILL),
        0x5A10_0220 => ("KeepteenLT1", b"MCRFSD37", GP37_SPILL),
        0x5A10_0320 => ("LilyGo_T-Echo", b"MCRFSD37", GP37_SPILL),
        0x5A10_0420 => ("LilyGo_T-Echo-Lite", b"MCRFSD37", GP37_SPILL),
        0x5A10_0520 => ("MeshTracker_X1", b"MCRFSD37", GP38_SPILL),
        0x5A10_0620 => ("Minewsemi_me25ls01", b"MCRFSD37", GP38_SPILL),
        0x5A10_0720 => ("PCA10056", b"MCRFSD37", GP37_SPILL),
        0x5A10_0820 => ("ProMicro", b"MCRFSD37", GP37_SPILL),
        0x5A10_0920 => ("SenseCap_Solar", b"MCRFSD37", GP38_SPILL),
        0x5A10_0020 => ("t1000e", b"MCRFSD37", GP38_SPILL),
        0x5A10_1120 => ("ThinkNode_M1", b"MCRFSD37", GP37_SPILL),
        0x5A10_1320 => ("ThinkNode_M3", b"MCRFSD37", GP37_SPILL),
        0x5A10_1620 => ("ThinkNode_M6", b"MCRFSD37", GP37_SPILL),
        0x5A10_1720 => ("WioTrackerL1", b"MCRFSD37", GP38_SPILL),
        0x5A34_0120 => ("RAK_3401", b"MCRFSD37", GP37_SPILL),
        0x5A46_3120 => ("RAK4631", b"MCRFSD37", GP37_SPILL),
        0x5A10_1820 => ("RAK_WisMesh_Tag", b"MCRFSD37", GP37_SPILL),
        0x5A10_1920 => ("Xiao_nrf52", b"MCRFSD37", GP38_SPILL),
        _ => return None,
    };
    Some(GpProfile {
        hw,
        marker,
        max_spill,
        sd06: target & 0xff == 0x20,
    })
}

/// SD06 receivers use assigned IDs rather than hashes of the environment name.
pub fn sd06_environment(target: u32) -> Option<String> {
    let profile = gp_profile(target).filter(|p| p.sd06)?;
    let prefix = match profile.hw {
        "RAK4631" => "RAK_4631",
        hw => hw,
    };
    Some(format!("{prefix}_repeater_sd06"))
}

#[derive(PartialEq)]
enum GpStorage {
    Standard,
    Packed,
    PackedRam,
    RecoveryRam,
    Removable,
}

impl GpStorage {
    fn allows(&self, spill: u32, profile: &GpProfile) -> bool {
        match self {
            Self::Standard => {
                spill <= profile.max_spill && matches!(spill, 0 | GP24_SPILL | GP37_SPILL)
            }
            Self::Packed => matches!(spill, 0 | PACKED_SPILL),
            Self::PackedRam => matches!(spill, 0 | PACKED_RAM),
            Self::Removable => {
                matches!(spill, 0 | PACKED_RAM) || spill == profile.max_spill + LOW_RAM
            }
            Self::RecoveryRam => matches!(spill, 0 | ZEPHYR_RAM | LOAN_RAM),
        }
    }
}

fn gp_image(image: &[u8], profile: &GpProfile) -> Result<Option<GpStorage>> {
    let v7 = profile.max_spill == GP38_SPILL;
    let limit = if v7 { 688 * 1024 } else { GP_APP_LIMIT };
    let layout = Nrf52Layout {
        app_base: if v7 {
            NRF52_APP_BASE_S140_V7
        } else {
            NRF52_APP_BASE_S140_V6
        },
        linked_app_end: NRF52_APP_END,
        stage_ceiling: NRF52_APP_END,
        flags: NRF52_LAYOUT_FLAG_HYBRID_RAM,
    };
    if image.len() > limit || parse_nrf52_layout(image)? != Some(layout) {
        return Ok(None);
    }
    let body = &image[..image.len() - ENDF_LEN - NRF52_LAYOUT_LEN];
    let has = |marker: &[u8; 8]| body.windows(8).any(|window| window == marker);
    if !has(profile.marker) {
        return Ok(None);
    }
    if profile.sd06 != has(b"MCRFPK06") {
        return Ok(None);
    }
    if profile.sd06 {
        return Ok(
            (!has(b"MCRFPK04") && !has(b"MCRFPK05") && !has(b"MCRFLR20")).then_some(
                if body.ends_with(b"MCRFRM01") {
                    GpStorage::Removable
                } else {
                    GpStorage::PackedRam
                },
            ),
        );
    }
    let packable = profile.hw == "RAK_3401" || profile.hw == "Heltec_t096";
    Ok(
        match (has(b"MCRFPK04"), has(b"MCRFPK05"), has(b"MCRFLR20")) {
            (false, false, false) => Some(GpStorage::Standard),
            _ if profile.max_spill != GP37_SPILL => None,
            (true, false, false) if packable => Some(GpStorage::Packed),
            (false, true, false) if packable => Some(GpStorage::PackedRam),
            (false, false, true) => Some(GpStorage::RecoveryRam),
            _ => None,
        },
    )
}

/// Only opt in with a matching receiver's live spill and preapp estimates.
/// Neither estimate alters the application workspace or the on-air format.
pub fn build_with_staging_limits(
    o: &BuildOpts,
    spill: u32,
    preapp_spill: u32,
    rak_qspi_kib: Option<u32>,
) -> Result<Built> {
    let from_fw = parse_ident(&o.fw);
    let upkr = o.patch_type == PatchType::InPlaceUpkr;
    if upkr {
        let base = o
            .base
            .as_deref()
            .context("in-place-upkr requires a base image")?;
        let from = parse_ident(base);
        ensure!(
            !o.force && o.hw_id.is_none()
                && o.fw_version.is_none() && o.target_id.is_none()
                && o.segment_size == NRF52_INPLACE_SEGMENT
                && !from.hw_id.is_empty() && from.hw_id == from_fw.hw_id
                && from.target_id != 0 && from.target_id == from_fw.target_id
                && parse_nrf52_layout(base)?.is_some() && parse_nrf52_layout(&o.fw)?.is_some(),
            "in-place-upkr requires matching nRF52 images with layout records, 4 KiB segments and no overrides"
        );
        if let Some(profile) = gp_profile(from_fw.target_id) {
            ensure!(
                profile.sd06,
                "legacy GP receivers do not support Upkr deltas"
            );
        }
    }
    if preapp_spill != 0 {
        ensure!(
            matches!(
                preapp_spill,
                GP24_SPILL
                    | GP37_SPILL
                    | PACKED_SPILL
                    | PACKED_RAM
                    | ZEPHYR_RAM
                    | LOAN_RAM
                    | LOAN_RAM_V7
            ) && (2 * NRF52_INPLACE_SEGMENT..=8 * NRF52_INPLACE_SEGMENT).contains(&spill)
                && spill % NRF52_INPLACE_SEGMENT == 0,
            "preapp spill requires a supported live estimate and 2-8 settings spill pages"
        );
    }
    if preapp_spill != 0
        || gp_profile(from_fw.target_id).is_some()
        || o.target_id.and_then(gp_profile).is_some()
        || o.base
            .as_deref()
            .is_some_and(|b| gp_profile(parse_ident(b).target_id).is_some())
    {
        ensure!(
            matches!(o.patch_type, PatchType::InPlace | PatchType::InPlaceUpkr)
                && rak_qspi_kib.is_none()
                && !o.force
                && o.hw_id.is_none()
                && o.fw_version.is_none()
                && o.target_id.is_none(),
            "GP24/GP37 requires an internal in-place delta without force or identity overrides"
        );
        let base = o
            .base
            .as_deref()
            .context("preapp spill requires a base image")?;
        let from = parse_ident(base);
        let to = &from_fw;
        let profile = gp_profile(to.target_id).context("expected a GP24 or GP37 target")?;
        let storage = gp_image(base, &profile)?;
        ensure!(
            from.hw_id == profile.hw
                && from.target_id == to.target_id
                && from.hw_id == to.hw_id
                && storage.as_ref().is_some_and(|s| s.allows(preapp_spill, &profile))
                && if profile.sd06 {
                    gp_image(&o.fw, &profile)?.is_some_and(|s| s.allows(preapp_spill, &profile))
                } else {
                    storage == gp_image(&o.fw, &profile)?
                },
            "preapp spill requires matching GP24/GP37 internal hybrid images within the S140 application limit including EndF"
        );
    }
    if let Some(kib) = rak_qspi_kib {
        ensure!(
            matches!(o.patch_type, PatchType::InPlace | PatchType::InPlaceUpkr)
                && spill == 0 && !o.force && o.hw_id.is_none() && o.target_id.is_none(),
            "RAK QSPI requires an in-place delta without settings spill, force or identity overrides"
        );
        ensure!(
            (4..=16384).contains(&kib) && kib % 4 == 0,
            "invalid RAK QSPI staging capacity (expected whole 4 KiB pages, up to 16 MiB)"
        );
        let base = o
            .base
            .as_deref()
            .context("RAK QSPI requires a base image")?;
        let from = parse_ident(base);
        let to = parse_ident(&o.fw);
        let env = match from.hw_id.as_str() {
            "RAK4631" => "RAK_4631_repeater_unified_lora_ota",
            "RAK_3401" => "RAK_3401_repeater_unified_lora_ota",
            _ => bail!("RAK QSPI requires a Unified RAK base image"),
        };
        ensure!(
            from.target_id == target_id_for_env(env)
                && from.target_id == to.target_id
                && from.hw_id == to.hw_id
                && parse_nrf52_layout(base)?.is_some_and(Nrf52Layout::auto_store)
                && parse_nrf52_layout(&o.fw)?.is_some_and(Nrf52Layout::auto_store),
            "RAK QSPI requires matching Unified RAK identities and adaptive layouts"
        );
    }
    ensure!(
        o.block_size > 1
            && o.block_size <= MAX_APPLICATION_BLOCK_SIZE
            && o.block_size.is_power_of_two(),
        "application block size must be a power of two between 2 and {MAX_APPLICATION_BLOCK_SIZE} bytes"
    );

    // Resolve identity: explicit flags win over the firmware's self-describing EndF trailer.
    let ident = FwIdent {
        fw_version: o.fw_version.unwrap_or(from_fw.fw_version),
        target_id: o.target_id.unwrap_or(from_fw.target_id),
        hw_id: o.hw_id.clone().unwrap_or(from_fw.hw_id),
    };

    // The target image (EndF-trailed) is what image_size/image_hash always describe.
    let (image, _body_hash) = ensure_endf(&o.fw, &ident);

    // Full: the payload IS the image. Delta: the payload is a detools patch base_image -> image, and
    // base_hash pins the running image it applies to (the device checks it against its EndF body_hash).
    let DeltaBuilt {
        codec,
        payload,
        base_hash,
        inplace,
    } = match &o.base {
        None => DeltaBuilt {
            codec: Codec::Full,
            payload: image.clone(),
            base_hash: [0u8; 8],
            inplace: None,
        },
        Some(base_fw) => build_delta(o, &ident, &image, base_fw)?,
    };
    let is_full = codec == Codec::Full;

    let leaves = merkle::leaf_hashes(&payload, o.block_size as usize);
    let block_count = leaves.len();
    if !(1..=0xFFFF).contains(&block_count) {
        bail!("payload yields an invalid block count ({block_count})");
    }
    let root = merkle::root(&leaves);
    let image_hash = sha256(&image);
    let signed = o.sign_seed.is_some();

    // ---- assemble the fixed 197-byte manifest ----
    let mut mf = [0u8; MFL];
    mf[off::FORMAT_VER] = FORMAT_VER;
    mf[off::FLAGS] = if is_full { MFLAG_FULL } else { 0 } | if signed { MFLAG_SIGNED } else { 0 };
    mf[off::HASH_ALGO] = HASH_ALGO_SHA256;
    wr_u32(&mut mf, off::TARGET_ID, ident.target_id);
    wr_u32(&mut mf, off::FW_VERSION, ident.fw_version);
    wr_u32(&mut mf, off::IMAGE_SIZE, image.len() as u32);
    wr_u32(&mut mf, off::PAYLOAD_SIZE, payload.len() as u32);
    mf[off::BLOCK_SIZE_LOG2] = block_size_log2(o.block_size);
    mf[off::MERKLE_ROOT..off::MERKLE_ROOT + 4].copy_from_slice(&root);
    mf[off::IMAGE_HASH..off::IMAGE_HASH + 32].copy_from_slice(&image_hash);
    mf[off::CODEC_ID] = codec as u8;
    let hw = ident.hw_id.as_bytes();
    mf[off::HW_ID..off::HW_ID + hw.len().min(HW_ID_LEN)]
        .copy_from_slice(&hw[..hw.len().min(HW_ID_LEN)]);
    mf[off::BASE_HASH..off::BASE_HASH + 8].copy_from_slice(&base_hash); // zero for a full image
    if let Some(seed) = &o.sign_seed {
        mf[off::SIGNER..off::SIGNER + 32].copy_from_slice(&ed25519_public_from_seed(seed));
        let sig = ed25519_sign(seed, &mf[..SIGNED_LEN]);
        mf[off::SIGNATURE..off::SIGNATURE + 64].copy_from_slice(&sig);
    }
    mf[off::APPROVAL..off::APPROVAL + 4].copy_from_slice(&APPROVAL_NONE);

    // ---- container = MAGIC ‖ total(4) ‖ manifest ‖ leaves[] ‖ payload ‖ TRAILER ----
    let leaves_bytes: Vec<u8> = leaves.into_iter().flatten().collect();
    let total = HEADER_LEN + MFL + leaves_bytes.len() + payload.len() + TRAILER_LEN;
    ensure!(total <= u32::MAX as usize, ".mota container is too large");
    let mut staging_capacity = None;
    if let Some(kib) = rak_qspi_kib {
        let plan = inplace.context("missing RAK in-place plan")?;
        let layout = plan.base_layout.context("missing RAK base layout")?;
        let page = NRF52_INPLACE_SEGMENT;
        // Keep the final internal page for the rollback journal. External flash
        // stores the page-rounded package followed by a copy of the running app.
        ensure!(
            plan.memory + page <= layout.stage_ceiling - layout.app_base,
            "RAK QSPI workspace overlaps rollback journal"
        );
        let base_len = o.base.as_ref().context("missing RAK base image")?.len();
        let required = total.div_ceil(page as usize) + base_len.div_ceil(page as usize);
        ensure!(
            required <= (kib / 4) as usize,
            "container and rollback image require {required} pages, exceeding {kib} KiB of RAK QSPI staging"
        );
    } else if let Some(plan) = inplace {
        staging_capacity = validate_staging_fit(plan, total, spill, preapp_spill)?;
    } else {
        ensure!(spill == 0, "settings spill requires an in-place delta");
    }
    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&(total as u32).to_le_bytes());
    bytes.extend_from_slice(&mf);
    bytes.extend_from_slice(&leaves_bytes);
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&TRAILER);

    let manifest = Manifest::parse(&bytes)?; // our own output must parse
    let suggested_name = suggested_name(&ident, codec, &root);
    Ok(Built {
        bytes,
        suggested_name,
        manifest,
        inplace_memory: inplace.map(|p| p.memory),
        staging_capacity,
    })
}

/// Diff `base_fw` against the target `image` into a detools patch (the delta payload), returning the codec,
/// that patch, and the 8-byte `base_hash` the device matches against its running image's EndF body hash.
fn build_delta(o: &BuildOpts, ident: &FwIdent, image: &[u8], base_fw: &[u8]) -> Result<DeltaBuilt> {
    // The delta must apply to the device's *actual* running image, which carries its own EndF trailer.
    // Requiring one here stops a silently-wrong patch built against a re-stamped base (it would fail the
    // on-device base_hash check anyway, but failing early is clearer).
    if !has_endf(base_fw) {
        bail!(
            "--base must be a real firmware image with its EndF trailer (the device's running image); \
             this one has none"
        );
    }
    let base_ident = parse_ident(base_fw);
    if !o.force && base_ident.hw_id != ident.hw_id {
        bail!(
            "base hardware {:?} != target hardware {:?}; a cross-hardware delta will not apply (use --force to override)",
            base_ident.hw_id,
            ident.hw_id
        );
    }
    let (base_image, base_hash) = ensure_endf(base_fw, &base_ident);

    // Only codec 3 invokes the optional Upkr host encoder.
    let delta = match o.patch_type {
        PatchType::Sequential => DeltaBuilt {
            codec: Codec::DetoolsSequential,
            payload: crate::encode::encode_sequential(&base_image, image),
            base_hash,
            inplace: None,
        },
        PatchType::InPlace | PatchType::InPlaceUpkr => {
            let plan = plan_inplace(o, &base_image, image)?;
            let (mut payload, body) =
                crate::encode::inplace_parts(&base_image, image, plan.memory, o.segment_size);
            let codec = if o.patch_type == PatchType::InPlaceUpkr {
                crate::upkr::append_frames(&mut payload, &body)?;
                Codec::DetoolsInplaceUpkr
            } else {
                payload.extend(body);
                Codec::DetoolsInplace
            };
            DeltaBuilt {
                codec,
                payload,
                base_hash,
                inplace: Some(plan),
            }
        }
    };
    Ok(delta)
}

/// Smallest detools window that satisfies the decoder's destructive-write geometry:
///
/// - the complete target must fit in `memory`, and
/// - the complete base must fit below `memory - shift`, where detools requires at least a two-segment
///   shift.  Rounding the base up to a segment before adding those two segments proves that bound.
fn minimum_inplace_memory(base_len: usize, target_len: usize, segment: u32) -> Result<u32> {
    ensure!(segment != 0, "in-place: --segment-size must be non-zero");
    let seg = u64::from(segment);
    let align = |n: usize| -> Result<u64> {
        let n = u64::try_from(n).context("firmware image length does not fit u64")?;
        n.checked_add(seg - 1)
            .map(|v| v / seg * seg)
            .context("in-place memory calculation overflow")
    };
    let base = align(base_len)?
        .checked_add(2 * seg)
        .context("in-place base/shift memory calculation overflow")?;
    let target = align(target_len)?;
    u32::try_from(base.max(target)).context("required in-place memory exceeds 32 bits")
}

fn image_fits_layout(which: &str, image_len: usize, layout: Nrf52Layout) -> Result<()> {
    let ceiling = layout.linked_app_end.min(layout.stage_ceiling);
    let capacity = ceiling
        .checked_sub(layout.app_base)
        .context("invalid nRF52 image layout")?;
    ensure!(
        image_len <= capacity as usize,
        "{which} image is {image_len} bytes but its authenticated nRF52 layout permits only {capacity} bytes"
    );
    Ok(())
}

fn plan_inplace(o: &BuildOpts, base_image: &[u8], target_image: &[u8]) -> Result<InplacePlan> {
    ensure!(
        o.segment_size != 0,
        "in-place: --segment-size must be non-zero"
    );
    let base_layout = parse_nrf52_layout(base_image).context("base nRF52 layout record")?;
    let target_layout = parse_nrf52_layout(target_image).context("target nRF52 layout record")?;

    if let Some(layout) = base_layout {
        image_fits_layout("base", base_image.len(), layout)?;
    }
    if let Some(layout) = target_layout {
        image_fits_layout("target", target_image.len(), layout)?;
    }
    if let (Some(base), Some(target)) = (base_layout, target_layout) {
        ensure!(
            base.app_base == target.app_base,
            "in-place: base app address 0x{:X} != target app address 0x{:X}; refusing a cross-SoftDevice layout",
            base.app_base,
            target.app_base
        );
    }
    if base_layout.is_some() {
        ensure!(
            o.segment_size == NRF52_INPLACE_SEGMENT,
            "in-place: an authenticated nRF52 base layout requires --segment-size {}",
            NRF52_INPLACE_SEGMENT
        );
    }

    let minimum = minimum_inplace_memory(base_image.len(), target_image.len(), o.segment_size)?;
    let layout_auto = base_layout.is_some() && target_layout.is_some();
    let (memory, legacy_auto) = match o.inplace_memory {
        Some(memory) => (memory, false),
        None if layout_auto => (minimum, false),
        None => (NRF52_FALLBACK_INPLACE_MEMORY, true),
    };
    ensure!(
        memory != 0 && memory % o.segment_size == 0,
        "in-place: --inplace-memory ({memory}) must be a non-zero multiple of --segment-size ({})",
        o.segment_size
    );
    if memory < minimum {
        if legacy_auto {
            bail!(
                "in-place: legacy default memory 0x{memory:X} is too small for base={}B target={}B; \
                 at least 0x{minimum:X} is required. Build both images with an authenticated mOTALay1 \
                 record for automatic sizing, or pass --inplace-memory 0x{minimum:X} only after \
                 verifying the installed bootloader/storage ceiling",
                base_image.len(),
                target_image.len()
            );
        }
        bail!(
            "in-place: --inplace-memory 0x{memory:X} is too small for base={}B target={}B; at least 0x{minimum:X} is required",
            base_image.len(),
            target_image.len()
        );
    }

    if legacy_auto {
        ensure!(
            o.segment_size == NRF52_INPLACE_SEGMENT,
            "in-place: legacy automatic sizing requires --segment-size {}; use an explicit \
             --inplace-memory only for a separately verified custom layout",
            NRF52_INPLACE_SEGMENT
        );
    }

    if let Some(layout) = base_layout {
        let apply_span = layout
            .application_ceiling()
            .checked_sub(layout.app_base)
            .context("invalid nRF52 application workspace")?;
        let workspace_span = if layout.external_backed() {
            apply_span
        } else {
            layout
                .stage_ceiling
                .checked_sub(layout.app_base)
                .context("invalid nRF52 internal staging workspace")?
        };
        ensure!(
            memory <= workspace_span,
            "in-place: memory 0x{memory:X} exceeds authenticated nRF52 workspace 0x{workspace_span:X}"
        );
        ensure!(
            target_image.len() <= apply_span as usize,
            "in-place: target image is {} bytes but the running layout's application workspace is {} bytes",
            target_image.len(),
            apply_span
        );
    }

    Ok(InplacePlan {
        memory,
        minimum_workspace: layout_auto && memory == minimum,
        base_layout,
        legacy_auto,
    })
}

fn validate_staging_fit(
    plan: InplacePlan,
    total: usize,
    spill: u32,
    preapp_spill: u32,
) -> Result<Option<u32>> {
    if spill != 0 {
        let layout = plan.base_layout.context("missing settings spill layout")?;
        ensure!(
            plan.minimum_workspace
                && layout.hybrid_ram()
                && !layout.external_backed()
                && layout.stage_ceiling == NRF52_APP_END
                && spill <= 8 * NRF52_INPLACE_SEGMENT
                && spill % NRF52_INPLACE_SEGMENT == 0,
            "settings spill requires internal hybrid staging, minimum workspace and 1-8 spare pages"
        );
    }
    let span = match plan.base_layout {
        Some(layout) if layout.external_backed() => return Ok(None),
        Some(layout) => layout
            .stage_ceiling
            .checked_sub(layout.app_base)
            .context("invalid nRF52 staging span")?,
        None if plan.legacy_auto => NRF52_FALLBACK_FLASH_SPAN,
        None => return Ok(None), // an explicit legacy override has no authenticated physical ceiling
    };
    let page = u64::from(NRF52_INPLACE_SEGMENT);
    let total = u64::try_from(total).context(".mota length does not fit u64")?;
    let page_round_up = |value: u64| -> Result<u64> {
        value
            .checked_add(page - 1)
            .map(|v| v / page * page)
            .context("staged container size overflow")
    };
    let hybrid = plan.base_layout.is_some_and(Nrf52Layout::hybrid_ram);
    let flash = span.saturating_sub(plan.memory) / NRF52_INPLACE_SEGMENT * NRF52_INPLACE_SEGMENT;
    let tail_capacity = if hybrid && flash != 0 {
        NRF52_HYBRID_RAM_SIZE + spill + preapp_spill
    } else {
        0
    };
    let capacity = flash + tail_capacity;
    let staged = if hybrid {
        // MeshCore always keeps a page in flash for the header, manifest
        // and APRV. Only count space beyond retained RAM when the receiver
        // reports a validated spill estimate. It checks availability again
        // before staging the tail.
        page_round_up(total.saturating_sub(u64::from(tail_capacity)))?.max(page)
    } else {
        page_round_up(total)?
    };
    let used = u64::from(plan.memory)
        .checked_add(staged)
        .context("in-place workspace calculation overflow")?;
    // The OTA runner retries only this specific capacity error after a
    // read-only query for the receiver's additional staging estimate.
    if hybrid && used > u64::from(span) {
        bail!(
            "in-place: {total}-byte container exceeds authenticated hybrid flash/RAM staging \
             (capacity={capacity}B, 0x{:X} workspace plus {staged} bytes page-rounded, span 0x{span:X})",
            plan.memory
        );
    }
    ensure!(
        used <= u64::from(span),
        "in-place: memory 0x{:X} plus the {}-byte container ({} bytes page-rounded) exceeds the authenticated staging span 0x{:X}",
        plan.memory,
        total,
        staged,
        span
    );
    Ok(Some(capacity))
}

/// log2 of a power-of-two block size (2048 → 11).
fn block_size_log2(bs: u32) -> u8 {
    (u32::BITS - 1 - bs.max(1).leading_zeros()) as u8
}

/// `<hw|fw>_<target8>_v<version>_<full|seqdelta|ipdelta>_<mid8>.mota`
fn suggested_name(ident: &FwIdent, codec: Codec, root: &[u8; 4]) -> String {
    let hw = if ident.hw_id.is_empty() {
        "fw"
    } else {
        ident.hw_id.as_str()
    };
    format!(
        "{hw}_{:08X}_v{}_{}_{}.mota",
        ident.target_id,
        version_str(ident.fw_version),
        codec.name_tag(),
        hex::encode_upper(root)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_memory_reserves_two_segments_after_rounded_base() {
        assert_eq!(
            minimum_inplace_memory(707_348, 707_396, 4096).unwrap(),
            0xAF000
        );
        assert_eq!(minimum_inplace_memory(1, 0x6001, 4096).unwrap(), 0x7000);
    }

    #[test]
    fn internal_layout_accounts_for_page_rounded_container() {
        let layout = Nrf52Layout {
            app_base: NRF52_APP_BASE_S140_V6,
            linked_app_end: NRF52_APP_END,
            stage_ceiling: NRF52_APP_END,
            flags: 0,
        };
        let span = layout.stage_ceiling - layout.app_base;
        let plan = InplacePlan {
            memory: span - 0x1000,
            minimum_workspace: true,
            base_layout: Some(layout),
            legacy_auto: false,
        };
        assert!(validate_staging_fit(plan, 4096, 0, 0).is_ok());
        let err = validate_staging_fit(plan, 4097, 0, 0)
            .unwrap_err()
            .to_string();
        assert!(err.contains("page-rounded"), "unexpected error: {err}");
    }

    #[test]
    fn external_layout_does_not_charge_container_against_internal_workspace() {
        let layout = Nrf52Layout {
            app_base: NRF52_APP_BASE_S140_V7,
            linked_app_end: NRF52_APP_END,
            stage_ceiling: NRF52_APP_END,
            flags: NRF52_LAYOUT_FLAG_QSPI,
        };
        let plan = InplacePlan {
            memory: layout.application_ceiling() - layout.app_base,
            minimum_workspace: true,
            base_layout: Some(layout),
            legacy_auto: false,
        };
        assert!(validate_staging_fit(plan, 1_000_000, 0, 0).is_ok());
    }

    #[test]
    fn hybrid_layout_charges_only_deterministic_flash_prefix() {
        let layout = Nrf52Layout {
            app_base: NRF52_APP_BASE_S140_V6,
            linked_app_end: NRF52_APP_END,
            stage_ceiling: NRF52_APP_END,
            flags: NRF52_LAYOUT_FLAG_HYBRID_RAM,
        };
        let span = layout.stage_ceiling - layout.app_base;
        let plan = InplacePlan {
            memory: span - 0x2000,
            minimum_workspace: true,
            base_layout: Some(layout),
            legacy_auto: false,
        };

        // An overflow just beyond one page needs a two-page flash prefix.
        assert!(validate_staging_fit(plan, NRF52_HYBRID_RAM_SIZE as usize + 0x1001, 0, 0).is_ok());
        // One byte beyond that two-page band charges a third page and no
        // longer fits beside the selected detools workspace.
        let err = validate_staging_fit(plan, NRF52_HYBRID_RAM_SIZE as usize + 0x2001, 0, 0)
            .unwrap_err()
            .to_string();
        assert!(err.contains("page-rounded"), "unexpected error: {err}");
    }

    #[test]
    fn hybrid_layout_keeps_small_pure_flash_packages_buildable() {
        let layout = Nrf52Layout {
            app_base: NRF52_APP_BASE_S140_V6,
            linked_app_end: NRF52_APP_END,
            stage_ceiling: NRF52_APP_END,
            flags: NRF52_LAYOUT_FLAG_HYBRID_RAM,
        };
        let plan = InplacePlan {
            memory: layout.stage_ceiling - layout.app_base - 0x1000,
            minimum_workspace: true,
            base_layout: Some(layout),
            legacy_auto: false,
        };
        assert!(validate_staging_fit(plan, 0x1000, 0, 0).is_ok());
    }

    #[test]
    fn adaptive_hybrid_layout_splits_flash_and_retained_ram() {
        let layout = Nrf52Layout {
            app_base: NRF52_APP_BASE_S140_V6,
            linked_app_end: NRF52_APP_END,
            stage_ceiling: NRF52_APP_END,
            flags: NRF52_LAYOUT_FLAG_HYBRID_RAM | NRF52_LAYOUT_FLAG_AUTO_STORE,
        };
        let span = layout.stage_ceiling - layout.app_base;
        let plan = InplacePlan {
            memory: span - 0x1000,
            minimum_workspace: true,
            base_layout: Some(layout),
            legacy_auto: false,
        };
        assert!(validate_staging_fit(plan, 4096, 0, 0).is_ok());
        assert!(validate_staging_fit(plan, 17 * 4096, 0, 0).is_ok());
        let err = validate_staging_fit(plan, 17 * 4096 + 1, 0, 0).unwrap_err();
        assert!(err
            .to_string()
            .contains("exceeds authenticated hybrid flash/RAM staging"));
        assert!(validate_staging_fit(plan, 18 * 4096, 0, 0).is_err());
        assert!(validate_staging_fit(plan, 22 * 4096, 20480, 0).is_ok());
        assert!(validate_staging_fit(plan, 22 * 4096 + 1, 20480, 0).is_err());
        // Both pre-application profiles keep the same internal hybrid layout.
        let plan = InplacePlan {
            base_layout: Some(Nrf52Layout {
                flags: NRF52_LAYOUT_FLAG_HYBRID_RAM,
                ..layout
            }),
            memory: GP_APP_LIMIT as u32 + 2 * NRF52_INPLACE_SEGMENT,
            ..plan
        };
        // 23 flash pages above the apply workspace + 16 RAM + 5 spill + 24 GP24.
        assert_eq!(GP24_SPILL, 98304);
        for (preapp, kib) in [(0, 176u32), (GP24_SPILL, 272)] {
            let capacity = kib * 1024;
            assert_eq!(
                validate_staging_fit(plan, capacity as usize, 20480, preapp).unwrap(),
                Some(capacity)
            );
            let err = validate_staging_fit(plan, capacity as usize + 1, 20480, preapp).unwrap_err();
            assert!(err.to_string().contains(&format!("capacity={capacity}B")));
        }
        assert_eq!(GP37_SPILL, 151552);
        for (preapp, kib) in [
            (0, 180u32),
            (PACKED_SPILL, 228),
            (PACKED_RAM, 248),
            (GP24_SPILL, 276),
            (ZEPHYR_RAM, 296),
            (GP37_SPILL, 328),
            (LOAN_RAM, 348),
        ] {
            let capacity = kib * 1024;
            assert_eq!(
                validate_staging_fit(plan, capacity as usize, 24576, preapp).unwrap(),
                Some(capacity)
            );
            assert!(validate_staging_fit(plan, capacity as usize + 1, 24576, preapp).is_err());
        }
        assert!(validate_staging_fit(plan, 68 * 4096 + 1, 20480, GP24_SPILL).is_err());
        let no_header = InplacePlan {
            memory: span,
            ..plan
        };
        assert!(validate_staging_fit(no_header, 4096, 20480, GP24_SPILL).is_err());
        for invalid in [1, 4095, 32769, 36864] {
            assert!(validate_staging_fit(plan, 18 * 4096, invalid, 0).is_err());
        }
        let oversized = InplacePlan {
            minimum_workspace: false,
            ..plan
        };
        assert!(validate_staging_fit(oversized, 18 * 4096, 4096, 0).is_err());
    }
}
