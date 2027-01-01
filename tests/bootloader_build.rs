use motatool::bootloader::{
    bootloader_image_crc32, bootloader_version_str, build_bootloader,
    extract_bootloader_region_from_hex, validate_bootloader_image_for_profile,
    validate_bootloader_inventory, BootloaderBoard, BootloaderBuildOpts, BOOTLOADER_BOARDS,
    CANDIDATE_MANIFEST_OFFSET, CAPS_MAGIC, CONTINUITY_MAGIC, IMAGE_SIZE, IMAGE_START,
    MANIFEST_MAGIC, PACKAGE_SIZE, STORAGE_INTERNAL_UPDATE, STORAGE_QSPI_UPDATE,
    STORAGE_RAK_AUTO_RECOVERY, STORAGE_RAK_AUTO_UPDATE, STORAGE_SD_UPDATE,
};
use motatool::crypto::ed25519_public_from_seed;
use motatool::format::{wr_u32, BOOT_FORMAT_VER, MFLAG_BOOTLOADER, MFLAG_FULL, MFLAG_SIGNED};
use motatool::{verify, Manifest};
use std::fmt::Write as _;
use std::process::Command;

const BOOT_VERSION: u32 = 0x0204_03FF;
const CAPS_OFFSET: usize = 0x80;
const TEST_SEED: [u8; 32] = [0x42; 32];

fn wr_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn synthetic_image(board: BootloaderBoard, storage: u8) -> Vec<u8> {
    let mut image = vec![0xFF; IMAGE_SIZE];
    wr_u32(&mut image, 0, 0x2004_0000);
    wr_u32(&mut image, 4, IMAGE_START + 0x101);
    if storage == STORAGE_RAK_AUTO_UPDATE
        || matches!(
            board,
            BootloaderBoard::WiscoreRak3401Auto
                | BootloaderBoard::WiscoreRak4631Auto
                | BootloaderBoard::MeshtrackerX1
        )
    {
        wr_u32(&mut image, 0, 0x2003_0000);
        image[0x90..0xA0].copy_from_slice(b"MOTARAMA\x01\x00\x48\x00\x00\x00\x01\x00");
        if storage == STORAGE_INTERNAL_UPDATE && board != BootloaderBoard::MeshtrackerX1 {
            image[0xA0..0xB0].copy_from_slice(b"MOTASTOR\x01\x00\x10\x00\x14\x00\x00\x00");
        }
    }

    image[CAPS_OFFSET..CAPS_OFFSET + 8].copy_from_slice(&CAPS_MAGIC);
    wr_u16(
        &mut image,
        CAPS_OFFSET + 8,
        if storage == STORAGE_RAK_AUTO_RECOVERY {
            2
        } else {
            3
        },
    );
    wr_u16(&mut image, CAPS_OFFSET + 10, 0x0005);
    image[CAPS_OFFSET + 12] = storage;
    image[CAPS_OFFSET + 13..CAPS_OFFSET + 16].fill(0);

    let manifest = CANDIDATE_MANIFEST_OFFSET;
    image[manifest..manifest + 8].copy_from_slice(&MANIFEST_MAGIC);
    wr_u16(&mut image, manifest + 8, 1);
    wr_u16(&mut image, manifest + 10, 44);
    wr_u32(&mut image, manifest + 12, IMAGE_START);
    wr_u32(&mut image, manifest + 16, IMAGE_SIZE as u32);
    wr_u32(&mut image, manifest + 20, board.board_id());
    image[manifest + 24..manifest + 40].fill(0);
    let name = board.device_name().as_bytes();
    image[manifest + 24..manifest + 24 + name.len()].copy_from_slice(name);

    let continuity = manifest + 44;
    image[continuity..continuity + 8].copy_from_slice(&CONTINUITY_MAGIC);
    wr_u16(&mut image, continuity + 8, 2);
    wr_u16(&mut image, continuity + 10, 32);
    wr_u32(&mut image, continuity + 12, BOOT_VERSION);
    let compatibility = board.compatibility();
    wr_u16(&mut image, continuity + 16, compatibility.softdevice_family);
    wr_u16(&mut image, continuity + 18, compatibility.softdevice_fwid);
    wr_u32(&mut image, continuity + 20, compatibility.app_base);
    wr_u16(&mut image, continuity + 24, compatibility.layout_abi);
    wr_u16(&mut image, continuity + 26, 0);
    wr_u32(&mut image, continuity + 28, 0);

    let crc_offset = manifest + 40;
    image[crc_offset..crc_offset + 4].fill(0);
    let crc = bootloader_image_crc32(&image, crc_offset);
    wr_u32(&mut image, crc_offset, crc);
    image
}

fn build_for(board: BootloaderBoard, storage: u8) -> motatool::Built {
    build_bootloader(&BootloaderBuildOpts {
        image: synthetic_image(board, storage),
        board,
        storage_profile: storage,
        sign_seed: Some(TEST_SEED),
    })
    .unwrap()
}

fn tower_combined_image() -> Vec<u8> {
    let mut image = synthetic_image(BootloaderBoard::HeltecMeshTowerV2, STORAGE_SD_UPDATE);
    wr_u32(&mut image, 0, 0x2003_0000);
    image[0x90..0xB0].copy_from_slice(
        b"MOTARAMA\x01\x00\x48\x00\x00\x00\x01\x00MOTASTOR\x01\x00\x10\x00\x02\x00\x00\x00",
    );
    refresh_image_crc(&mut image);
    image
}

fn refresh_image_crc(image: &mut [u8]) {
    let offset = CANDIDATE_MANIFEST_OFFSET + 40;
    let crc = bootloader_image_crc32(image, offset);
    wr_u32(image, offset, crc);
}

#[test]
fn combined_tower_preserves_sd_identity_and_signed_package_contract() {
    let image = tower_combined_image();
    let board = BootloaderBoard::HeltecMeshTowerV2;
    let identity = validate_bootloader_image_for_profile(&image, board, STORAGE_SD_UPDATE).unwrap();
    assert_eq!(identity.storage_flags, STORAGE_SD_UPDATE);
    assert!(validate_bootloader_image_for_profile(&image, board, STORAGE_INTERNAL_UPDATE).is_err());
    let built = build_bootloader(&BootloaderBuildOpts {
        image,
        board,
        storage_profile: STORAGE_SD_UPDATE,
        sign_seed: Some(TEST_SEED),
    })
    .unwrap();
    assert!(verify(&built.bytes).is_empty());
    assert_eq!(built.bytes.len(), PACKAGE_SIZE);
    assert_eq!(
        Manifest::parse(&built.bytes).unwrap().target_id,
        board.target_id()
    );
}

#[test]
fn combined_tower_rejects_bad_optional_records_and_ram_contract() {
    let board = BootloaderBoard::HeltecMeshTowerV2;
    for offset in [0x90, 0x98, 0x9A, 0x9C, 0xA8, 0xAA, 0xAC, 0xAD] {
        let mut image = tower_combined_image();
        image[offset] ^= 1;
        refresh_image_crc(&mut image);
        assert!(
            validate_bootloader_image_for_profile(&image, board, STORAGE_SD_UPDATE).is_err(),
            "offset {offset:x}"
        );
    }
    for duplicate_ram_only in [false, true] {
        let mut image = tower_combined_image();
        let size = if duplicate_ram_only { 16 } else { 32 };
        image.copy_within(0x90..0x90 + size, 0x100);
        refresh_image_crc(&mut image);
        assert!(validate_bootloader_image_for_profile(&image, board, STORAGE_SD_UPDATE).is_err());
    }
    let mut image = tower_combined_image();
    wr_u32(&mut image, 0, 0x2004_0000);
    refresh_image_crc(&mut image);
    assert!(validate_bootloader_image_for_profile(&image, board, STORAGE_SD_UPDATE).is_err());
}

#[test]
fn optional_storage_cannot_cross_board_or_primary_profile() {
    for (board, primary, optional) in [
        (BootloaderBoard::HeltecMeshTowerV2, STORAGE_SD_UPDATE, 0x14),
        (
            BootloaderBoard::HeltecMeshTowerV2,
            STORAGE_INTERNAL_UPDATE,
            0x02,
        ),
        (
            BootloaderBoard::WiscoreRak3401,
            STORAGE_INTERNAL_UPDATE,
            0x02,
        ),
        (BootloaderBoard::Gat562, STORAGE_INTERNAL_UPDATE, 0x02),
    ] {
        let mut image = synthetic_image(board, primary);
        wr_u32(&mut image, 0, 0x2003_0000);
        image[0x90..0xB0].copy_from_slice(&tower_combined_image()[0x90..0xB0]);
        image[0xAC] = optional;
        refresh_image_crc(&mut image);
        assert!(validate_bootloader_image_for_profile(&image, board, primary).is_err());
    }
}

#[test]
fn qualified_inventory_builds_exact_v3_packages() {
    validate_bootloader_inventory().unwrap();
    for board in BOOTLOADER_BOARDS {
        let built = build_for(board, board.storage_profile());
        assert_eq!(built.bytes.len(), PACKAGE_SIZE, "{}", board.name());
        assert_eq!(built.manifest.format_ver, BOOT_FORMAT_VER);
        assert_eq!(
            built.manifest.flags,
            MFLAG_FULL | MFLAG_SIGNED | MFLAG_BOOTLOADER
        );
        assert_eq!(built.manifest.target_id, board.target_id());
        assert_eq!(built.manifest.hw_id, board.hw_id());
        assert_eq!(built.manifest.fw_version, BOOT_VERSION);
        assert_eq!(built.manifest.block_count, 40);
        assert!(built.inplace_memory.is_none());
        assert!(verify(&built.bytes).is_empty(), "{}", board.name());
    }

    let sd = build_for(BootloaderBoard::HeltecMeshTowerV2, STORAGE_SD_UPDATE);
    assert!(verify(&sd.bytes).is_empty());
}

#[test]
fn selected_board_and_storage_profile_are_enforced() {
    let t096 = synthetic_image(BootloaderBoard::HeltecT096, STORAGE_INTERNAL_UPDATE);
    assert!(validate_bootloader_image_for_profile(
        &t096,
        BootloaderBoard::HeltecT1,
        STORAGE_INTERNAL_UPDATE
    )
    .is_err());

    let tower_sd = synthetic_image(BootloaderBoard::HeltecMeshTowerV2, STORAGE_SD_UPDATE);
    assert!(validate_bootloader_image_for_profile(
        &tower_sd,
        BootloaderBoard::HeltecMeshTowerV2,
        STORAGE_INTERNAL_UPDATE
    )
    .is_err());
}

fn assert_x1_image_rejected(image: Vec<u8>, case: &str) {
    assert!(
        build_bootloader(&BootloaderBuildOpts {
            image,
            board: BootloaderBoard::MeshtrackerX1,
            storage_profile: STORAGE_INTERNAL_UPDATE,
            sign_seed: Some(TEST_SEED),
        })
        .is_err(),
        "accepted invalid X1 image: {case}"
    );
}

#[test]
fn meshtracker_x1_rejects_other_identities_platforms_and_storage() {
    let board = BootloaderBoard::MeshtrackerX1;
    assert_eq!(board.board_id(), BootloaderBoard::T1000E.board_id());
    assert_ne!(board.target_id(), BootloaderBoard::T1000E.target_id());
    assert_eq!(
        BootloaderBoard::from_identity(0x2886_0057, "X1INT_DFU"),
        Some(board)
    );
    for foreign in [BootloaderBoard::T1000E, BootloaderBoard::SensecapSolarP1] {
        assert_x1_image_rejected(
            synthetic_image(foreign, foreign.storage_profile()),
            foreign.name(),
        );
    }
    for name in ["T1KE_DFU", "SCAP_DFU", "X1_DFU"] {
        let mut image = synthetic_image(board, STORAGE_INTERNAL_UPDATE);
        let offset = CANDIDATE_MANIFEST_OFFSET + 24;
        image[offset..offset + 16].fill(0);
        image[offset..offset + name.len()].copy_from_slice(name.as_bytes());
        refresh_image_crc(&mut image);
        assert_x1_image_rejected(image, name);
    }
    for (family, fwid, app_base, abi) in [
        (132, 0x0123, 0x27000, 1),
        (140, 0x00B6, 0x27000, 1),
        (140, 0x0123, 0x26000, 1),
        (140, 0x0123, 0x27000, 2),
    ] {
        let mut image = synthetic_image(board, STORAGE_INTERNAL_UPDATE);
        let offset = CANDIDATE_MANIFEST_OFFSET + 44;
        wr_u16(&mut image, offset + 16, family);
        wr_u16(&mut image, offset + 18, fwid);
        wr_u32(&mut image, offset + 20, app_base);
        wr_u16(&mut image, offset + 24, abi);
        refresh_image_crc(&mut image);
        assert_x1_image_rejected(image, "continuity platform");
    }
    for storage in [STORAGE_SD_UPDATE, STORAGE_QSPI_UPDATE] {
        assert_x1_image_rejected(synthetic_image(board, storage), "external staging");
    }
    for length in [IMAGE_SIZE - 1, IMAGE_SIZE + 1] {
        let mut image = synthetic_image(board, STORAGE_INTERNAL_UPDATE);
        image.resize(length, 0xFF);
        assert_x1_image_rejected(image, "non-exact image length");
    }
}

#[test]
fn meshtracker_x1_requires_its_unique_fixed_ram_arena() {
    let board = BootloaderBoard::MeshtrackerX1;
    for offset in 0x90..0xA0 {
        let mut image = synthetic_image(board, STORAGE_INTERNAL_UPDATE);
        image[offset] ^= 1;
        refresh_image_crc(&mut image);
        assert_x1_image_rejected(image, &format!("RAM marker byte {offset:x}"));
    }
    let mut image = synthetic_image(board, STORAGE_INTERNAL_UPDATE);
    image.copy_within(0x90..0xA0, 0x100);
    refresh_image_crc(&mut image);
    assert_x1_image_rejected(image, "duplicate RAM marker");

    let mut image = synthetic_image(board, STORAGE_INTERNAL_UPDATE);
    wr_u32(&mut image, 0, 0x2003_0008);
    refresh_image_crc(&mut image);
    assert_x1_image_rejected(image, "stack enters the retained arena");
}

#[test]
fn compatible_rak_preserves_legacy_identity_and_optional_storage() {
    for (current, legacy) in [
        (
            BootloaderBoard::WiscoreRak3401Auto,
            BootloaderBoard::WiscoreRak3401,
        ),
        (
            BootloaderBoard::WiscoreRak4631Auto,
            BootloaderBoard::WiscoreRak4631Board,
        ),
    ] {
        assert_eq!(current.hw_id(), legacy.hw_id());
        assert_eq!(current.target_id(), legacy.target_id());
        assert_eq!(
            BootloaderBoard::from_identity(current.board_id(), current.device_name()),
            Some(current)
        );
        let image = synthetic_image(current, STORAGE_INTERNAL_UPDATE);
        validate_bootloader_image_for_profile(&image, legacy, STORAGE_INTERNAL_UPDATE).unwrap();
        // Selecting the adaptive profile requires the separate application marker.
        let old = synthetic_image(legacy, STORAGE_INTERNAL_UPDATE);
        assert!(
            validate_bootloader_image_for_profile(&old, current, STORAGE_INTERNAL_UPDATE).is_err()
        );
        for offset in [0xA8, 0xAA, 0xAC, 0xAD] {
            let mut invalid = image.clone();
            invalid[offset] ^= 1;
            let crc_offset = CANDIDATE_MANIFEST_OFFSET + 40;
            invalid[crc_offset..crc_offset + 4].fill(0);
            let crc = bootloader_image_crc32(&invalid, crc_offset);
            wr_u32(&mut invalid, crc_offset, crc);
            assert!(validate_bootloader_image_for_profile(
                &invalid,
                current,
                STORAGE_INTERNAL_UPDATE
            )
            .is_err());
        }
    }
}

#[test]
fn bootloader_version_labels_stable_and_preview_builds() {
    assert_eq!(bootloader_version_str(0x0204_03FF), "2.4.3");
    assert_eq!(bootloader_version_str(0x0204_030D), "2.4.3-preview.13");
}

#[test]
fn qualified_inventory_matches_release_contract() {
    let expected = [
        (
            BootloaderBoard::XiaoNrf52840Ble,
            0x2886_0044,
            "XIAO_BL_28860044",
            0x0123,
            0x0002_7000,
            0x0E,
        ),
        (
            BootloaderBoard::XiaoNrf52840BleSense,
            0x2886_0045,
            "XIAO_BL_28860045",
            0x0123,
            0x0002_7000,
            0x0E,
        ),
        (
            BootloaderBoard::Gat562,
            0xD50D_2D44,
            "NRF_BL_239A0029_GAT562_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::HeltecMeshTowerV2,
            0x1150_F50E,
            "NRF_BL_239A0071_TOWER_V2_OTA",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::Gat562MeshWatch13,
            0x2454_FB67,
            "NRF_BL_239A0029_GATW13_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::HeltecMeshPocketV2,
            0x9AA8_5D6A,
            "NRF_BL_239A0071_MESH_PKT_V2_OTA",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::HeltecMeshSolar,
            0xA980_F844,
            "NRF_BL_239A0071_SOLARINT_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::HeltecRc52,
            0x9812_0EB9,
            "NRF_BL_239A0071_RC52_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::LilygoTImpulsePlus,
            0x5DE4_7D22,
            "NRF_BL_239A00DA_LTIMP_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::LilygoTechoCard,
            0xDFDC_D20B,
            "NRF_BL_239A00DA_LTECARD_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::MeshTiny,
            0x1B8F_DAD8,
            "NRF_BL_239A0029_MT001_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::MuziBase,
            0xC04A_D037,
            "NRF_BL_239A0081_MUZIB_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::NanoG2Ultra,
            0x5805_25AA,
            "NRF_BL_42518695_NANOG2_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::HeltecMeshPocket,
            0x0592_77F4,
            "NRF_BL_239A0071_MESH_POCKET_OTA",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::HeltecT096,
            0x4235_4C85,
            "NRF_BL_239A0071_T096_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::HeltecT1,
            0xFC55_6FFC,
            "NRF_BL_239A0071_T1_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::HeltecT114,
            0x0C3F_2902,
            "NRF_BL_239A0071_T114_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::KeepteenLt1,
            0xDB2E_7B51,
            "NRF_BL_239A00B3_KeepteenLT1_OTA",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::MeshtrackerX1,
            0xCDDA_9FF9,
            "NRF_BL_28860057_X1INT_DFU",
            0x0123,
            0x0002_7000,
            0x0A,
        ),
        (
            BootloaderBoard::MinewsemiMx25le01,
            0x026A_A982,
            "NRF_BL_239A0029_MX25_DFU",
            0x0123,
            0x0002_7000,
            0x0A,
        ),
        (
            BootloaderBoard::PromicroNrf52840,
            0xAF79_E8CC,
            "NRF_BL_239A00B3_PROM_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::T1000E,
            0xE6F5_F03F,
            "NRF_BL_28860057_T1KE_DFU",
            0x0123,
            0x0002_7000,
            0x0A,
        ),
        (
            BootloaderBoard::ThinknodeM3,
            0x0CA4_1DB2,
            "NRF_BL_239A00DA_TNM3_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::WiscoreRak3401,
            0x2381_8A80,
            "NRF_BL_239A0029_3401_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::WiscoreRak4631Board,
            0x2D0D_F000,
            "NRF_BL_239A0029_4631_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::WiscoreRak3401Auto,
            0x2381_8A80,
            "NRF_BL_239A0029_3401_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::WiscoreRak4631Auto,
            0x2D0D_F000,
            "NRF_BL_239A0029_4631_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::WismeshTag,
            0xC72E_9C9C,
            "NRF_BL_239A0029_RTAG_DFU",
            0x00B6,
            0x0002_6000,
            0x0A,
        ),
        (
            BootloaderBoard::LilygoTecho,
            0xBBA6_7475,
            "NRF_BL_239A0029_LGTE_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::LilygoTechoLite,
            0xDFF3_CD4E,
            "NRF_BL_239A00DA_LTEL_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::Pca10056,
            0x48D1_16AE,
            "NRF_BL_239A00DA_N056_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::SensecapSolarP1,
            0xD677_B472,
            "NRF_BL_28860044_SCAP_DFU",
            0x0123,
            0x0002_7000,
            0x0E,
        ),
        (
            BootloaderBoard::ThinknodeM1,
            0x3F5E_2F7F,
            "NRF_BL_239A00DA_TNM1_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::ThinknodeM6,
            0x02D5_626D,
            "NRF_BL_239A00DA_TNM6_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::WioTrackerL1,
            0x2F33_6AE1,
            "NRF_BL_28861667_WTL1_DFU",
            0x0123,
            0x0002_7000,
            0x0E,
        ),
        (
            BootloaderBoard::WiscoreRak3401Rak13302W25q16,
            0xFEF2_55E8,
            "NRF_BL_239A0029_3401_W25Q16_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::WiscoreRak4631BoardRak15001SlotC,
            0xAD73_349E,
            "NRF_BL_239A0029_4631_15001C_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
        (
            BootloaderBoard::WiscoreRak4631W25q16,
            0x86D4_5B01,
            "NRF_BL_239A0029_4631_W25Q16_DFU",
            0x00B6,
            0x0002_6000,
            0x0E,
        ),
    ];

    assert_eq!(expected.len(), BOOTLOADER_BOARDS.len());

    for ((board, target_id, hw_id, fwid, app_base, storage), listed) in
        expected.into_iter().zip(BOOTLOADER_BOARDS)
    {
        assert_eq!(board, listed);
        assert_eq!(board.target_id(), target_id, "{}", board.name());
        assert_eq!(board.hw_id_str(), hw_id, "{}", board.name());
        assert_eq!(board.compatibility().softdevice_family, 140);
        assert_eq!(board.compatibility().softdevice_fwid, fwid);
        assert_eq!(board.compatibility().app_base, app_base);
        assert_eq!(board.compatibility().layout_abi, 1);
        assert_eq!(board.storage_profile(), storage);
    }
    assert_eq!(
        BootloaderBoard::HeltecMeshTowerV2.profile_name(STORAGE_SD_UPDATE),
        Some("heltec_mesh_tower_v2_sdcard")
    );
}

fn hex_record(address: u16, record_type: u8, data: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(data.len() + 4);
    bytes.push(data.len() as u8);
    bytes.extend_from_slice(&address.to_be_bytes());
    bytes.push(record_type);
    bytes.extend_from_slice(data);
    let checksum = 0u8.wrapping_sub(bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)));
    let mut line = String::from(":");
    for byte in bytes {
        write!(&mut line, "{byte:02X}").unwrap();
    }
    writeln!(&mut line, "{checksum:02X}").unwrap();
    line
}

fn image_as_intel_hex(image: &[u8]) -> String {
    let mut output = hex_record(0, 4, &[0x00, 0x0F]);
    for (offset, chunk) in image.chunks(16).enumerate() {
        output.push_str(&hex_record(0x4000 + (offset * 16) as u16, 0, chunk));
    }
    output.push_str(":00000001FF\n");
    output
}

#[test]
fn hex_extraction_clips_outside_region_and_fills_holes() {
    let lower = (0x10..0x20).collect::<Vec<u8>>();
    let upper = (0x80..0x90).collect::<Vec<u8>>();
    let mut encoded = hex_record(0, 4, &[0x00, 0x0F]);
    encoded.push_str(&hex_record(0x3FF8, 0, &lower));
    encoded.push_str(&hex_record(0xDFF8, 0, &upper));
    encoded.push_str(":00000001FF\n");

    let image = extract_bootloader_region_from_hex(encoded.as_bytes()).unwrap();
    assert_eq!(&image[..8], &lower[8..]);
    assert!(image[8..IMAGE_SIZE - 8].iter().all(|byte| *byte == 0xFF));
    assert_eq!(&image[IMAGE_SIZE - 8..], &upper[..8]);

    let mut conflicting = hex_record(0, 4, &[0x00, 0x0F]);
    conflicting.push_str(&hex_record(0x4000, 0, &[0xAA]));
    conflicting.push_str(&hex_record(0x4000, 0, &[0xBB]));
    conflicting.push_str(":00000001FF\n");
    let error = extract_bootloader_region_from_hex(conflicting.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(error.contains("conflicting Intel HEX data"), "{error}");
}

#[test]
fn cli_build_bootloader_matches_release_interface() {
    let board = BootloaderBoard::Gat562;
    let image = synthetic_image(board, STORAGE_INTERNAL_UPDATE);
    let encoded = image_as_intel_hex(&image);
    assert_eq!(
        extract_bootloader_region_from_hex(encoded.as_bytes()).unwrap(),
        image
    );

    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("gat562_bootloader.hex");
    let key = dir.path().join("signing.key");
    let output = dir.path().join("update-gat562.mota");
    std::fs::write(&input, encoded).unwrap();
    std::fs::write(&key, hex::encode_upper(TEST_SEED)).unwrap();

    let result = Command::new(env!("CARGO_BIN_EXE_motatool"))
        .arg("build-bootloader")
        .arg("--fw")
        .arg(&input)
        .arg("--board")
        .arg("gat562")
        .arg("--sign")
        .arg(&key)
        .arg("--fw-version")
        .arg("2.4.3.255")
        .arg("--out")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("board=gat562"), "{stdout}");

    let blob = std::fs::read(output).unwrap();
    assert_eq!(blob.len(), PACKAGE_SIZE);
    assert!(verify(&blob).is_empty());
    let manifest = Manifest::parse(&blob).unwrap();
    assert_eq!(manifest.signer, ed25519_public_from_seed(&TEST_SEED));
}

#[test]
fn cli_meshtracker_x1_builds_signed_and_unsigned_packages() {
    let board = BootloaderBoard::MeshtrackerX1;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("meshtracker_x1_bootloader.hex");
    let key = dir.path().join("signing.key");
    let output_dir = dir.path().join("packages");
    std::fs::write(
        &input,
        image_as_intel_hex(&synthetic_image(board, STORAGE_INTERNAL_UPDATE)),
    )
    .unwrap();
    std::fs::write(&key, hex::encode_upper(TEST_SEED)).unwrap();

    let result = Command::new(env!("CARGO_BIN_EXE_motatool"))
        .args(["build-bootloader", "--fw"])
        .arg(&input)
        .args(["--board", "meshtracker_x1", "--sign"])
        .arg(&key)
        .arg("--out-dir")
        .arg(&output_dir)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("board=meshtracker_x1"), "{stdout}");
    assert!(stdout.contains("target=CDDA9FF9"), "{stdout}");
    let packages: Vec<_> = std::fs::read_dir(&output_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(packages.len(), 1);
    let blob = std::fs::read(&packages[0]).unwrap();
    assert_eq!(blob.len(), PACKAGE_SIZE);
    assert!(verify(&blob).is_empty());
    let manifest = Manifest::parse(&blob).unwrap();
    assert_eq!(manifest.target_id, 0xCDDA_9FF9);
    assert_eq!(manifest.hw_id, board.hw_id());
    assert_eq!(manifest.signer, ed25519_public_from_seed(&TEST_SEED));
    assert_eq!(manifest.flags, MFLAG_FULL | MFLAG_SIGNED | MFLAG_BOOTLOADER);

    let unsigned_dir = dir.path().join("unsigned");
    let result = Command::new(env!("CARGO_BIN_EXE_motatool"))
        .args(["build-bootloader", "--fw"])
        .arg(&input)
        .args(["--board", "meshtracker_x1", "--out-dir"])
        .arg(&unsigned_dir)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let unsigned = std::fs::read(unsigned_dir.join(packages[0].file_name().unwrap())).unwrap();
    assert_eq!(unsigned.len(), PACKAGE_SIZE);
    assert!(verify(&unsigned).is_empty());
    let manifest = Manifest::parse(&unsigned).unwrap();
    assert_eq!(manifest.target_id, 0xCDDA_9FF9);
    assert_eq!(manifest.hw_id, board.hw_id());
    assert_eq!(manifest.flags, MFLAG_FULL | MFLAG_BOOTLOADER);
}

#[test]
fn serve_help_keeps_otafix_companion_compatibility_flag() {
    let result = Command::new(env!("CARGO_BIN_EXE_motatool"))
        .arg("serve")
        .arg("--help")
        .output()
        .unwrap();
    assert!(result.status.success());
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("--companion-terminal"), "{stdout}");
    assert!(stdout.contains("compatibility no-op"), "{stdout}");
}
