use motatool::endf::{build_nrf52_layout, ensure_endf, Nrf52Layout};
use motatool::format::{
    NRF52_APP_BASE_S140_V6, NRF52_APP_BASE_S140_V7, NRF52_APP_END, NRF52_INPLACE_SEGMENT,
};
use motatool::{build, BuildOpts, FwIdent, PatchType};

fn ident() -> FwIdent {
    FwIdent {
        fw_version: 0x0111_0100,
        target_id: 0x9841_1AC6,
        hw_id: "Heltec_t096".into(),
    }
}

fn image_with_layout(len: usize, layout: Nrf52Layout, salt: u8) -> Vec<u8> {
    let mut body: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(salt))
        .collect();
    body.extend_from_slice(&build_nrf52_layout(layout).unwrap());
    ensure_endf(&body, &ident()).0
}

fn opts(fw: Vec<u8>, base: Vec<u8>) -> BuildOpts {
    BuildOpts {
        fw,
        base: Some(base),
        patch_type: PatchType::InPlace,
        inplace_memory: None,
        segment_size: NRF52_INPLACE_SEGMENT,
        target_id: None,
        fw_version: None,
        hw_id: None,
        sign_seed: None,
        block_size: 1024,
        force: false,
    }
}

#[test]
fn layout_auto_sizes_from_complete_base_plus_two_pages() {
    let layout = Nrf52Layout {
        app_base: NRF52_APP_BASE_S140_V6,
        linked_app_end: NRF52_APP_END,
        stage_ceiling: NRF52_APP_END,
        flags: 0,
    };
    let base = image_with_layout(0x2500, layout, 3);
    let target = image_with_layout(0x2600, layout, 3);
    let expected = (((base.len() as u32 + 0xFFF) & !0xFFF) + 0x2000)
        .max((target.len() as u32 + 0xFFF) & !0xFFF);

    let built = build(&opts(target, base)).expect("layout-aware in-place build");
    assert_eq!(built.inplace_memory, Some(expected));
}

#[test]
fn legacy_default_fails_early_when_images_need_more_than_0x98000() {
    // No mOTALay1 records: the tool may not infer extra flash from the hardware name.  The EndF-trailed
    // base is large enough that base + detools' mandatory two-page shift exceeds the legacy window.
    let (base, _) = ensure_endf(&vec![0x11; 0x96000], &ident());
    let (target, _) = ensure_endf(&vec![0x22; 0x96020], &ident());
    let err = build(&opts(target, base))
        .err()
        .expect("oversized legacy build must fail")
        .to_string();
    assert!(
        err.contains("legacy default memory"),
        "unexpected error: {err}"
    );
    assert!(err.contains("at least 0x99000"), "unexpected error: {err}");
}

#[test]
fn layout_auto_sizing_rejects_cross_softdevice_app_addresses() {
    let v6 = Nrf52Layout {
        app_base: NRF52_APP_BASE_S140_V6,
        linked_app_end: NRF52_APP_END,
        stage_ceiling: NRF52_APP_END,
        flags: 0,
    };
    let v7 = Nrf52Layout {
        app_base: NRF52_APP_BASE_S140_V7,
        ..v6
    };
    let base = image_with_layout(4096, v6, 7);
    let target = image_with_layout(4096, v7, 7);
    let err = build(&opts(target, base))
        .err()
        .expect("cross-layout build must fail")
        .to_string();
    assert!(err.contains("cross-SoftDevice"), "unexpected error: {err}");
}

#[test]
fn preapp_spill_requires_the_matched_internal_hybrid_profile() {
    use motatool::build::build_with_staging_limits;
    use motatool::format::{NRF52_LAYOUT_FLAG_HYBRID_RAM, NRF52_LAYOUT_FLAG_QSPI};

    let layout = Nrf52Layout {
        app_base: NRF52_APP_BASE_S140_V6,
        linked_app_end: NRF52_APP_END,
        stage_ceiling: NRF52_APP_END,
        flags: NRF52_LAYOUT_FLAG_HYBRID_RAM,
    };
    let image = |hw: &str, target_id, l, marker: &[u8], len: usize| {
        let mut body = vec![3; len - 80];
        body[..marker.len()].copy_from_slice(marker);
        body.extend_from_slice(&build_nrf52_layout(l).unwrap());
        ensure_endf(
            &body,
            &FwIdent {
                target_id,
                hw_id: hw.into(),
                ..ident()
            },
        )
        .0
    };
    let seed = motatool::crypto::ed25519_keygen().0;
    let signed = |fw, base| BuildOpts {
        sign_seed: Some(seed),
        ..opts(fw, base)
    };
    for (hw, tid, app_base, full) in [
        ("RAK4631", 0x5A46_3120, NRF52_APP_BASE_S140_V6, 172032),
        ("t1000e", 0x5A10_0020, NRF52_APP_BASE_S140_V7, 176128),
    ] {
        let geometry = Nrf52Layout { app_base, ..layout };
        let old = image(hw, tid, geometry, b"MCRFSD37 MCRFPK06", 2048);
        let mut body = vec![3; 2048 - 80];
        body[..17].copy_from_slice(b"MCRFSD37 MCRFPK06");
        body[2048 - 88..].copy_from_slice(b"MCRFRM01");
        body.extend_from_slice(&build_nrf52_layout(geometry).unwrap());
        let id = FwIdent {
            target_id: tid,
            hw_id: hw.into(),
            ..ident()
        };
        let current = ensure_endf(&body, &id).0;
        let pair = signed(current.clone(), current.clone());
        for spill in [69632, full] {
            let built = build_with_staging_limits(&pair, 8192, spill, None).unwrap();
            assert!(motatool::verify(&built.bytes).is_empty());
        }
        let wrong = if full == 172032 { 176128 } else { 172032 };
        assert!(build_with_staging_limits(&pair, 8192, wrong, None).is_err());
        for mixed in [signed(old.clone(), current.clone()), signed(current, old)] {
            assert!(build_with_staging_limits(&mixed, 8192, full, None).is_err());
        }
    }
    for (hw, tid) in [("RAK_3401", 0x5A34_0120), ("Heltec_t096", 0x5A00_9620)] {
        let a = image(hw, tid, layout, b"MCRFSD37 MCRFPK06", 2048);
        let mut pair = signed(a.clone(), a.clone());
        assert!(build_with_staging_limits(&pair, 8192, 69632, None).is_ok());
        assert!(build_with_staging_limits(&pair, 8192, 151552, None).is_err());
        pair.patch_type = PatchType::InPlaceUpkr;
        if std::process::Command::new("upkr")
            .arg("--help")
            .output()
            .is_ok()
        {
            let built = build(&pair).unwrap();
            assert_eq!(built.manifest.codec_id, 3);
            assert_eq!(built.bytes[built.manifest.payload_off()], 0x12);
            assert!(motatool::verify(&built.bytes).is_empty());
        }
        pair.sign_seed = None;
        if std::process::Command::new("upkr")
            .arg("--help")
            .output()
            .is_ok()
        {
            let unsigned = build(&pair).unwrap();
            assert_eq!(unsigned.manifest.codec_id, 3);
            assert!(!unsigned.manifest.is_signed());
            assert!(motatool::verify(&unsigned.bytes).is_empty());
        }
        pair.sign_seed = Some(seed);
        pair.base = Some(image(hw, tid, layout, b"MCRFSD37 MCRFPK05", 2048));
        assert!(build(&pair).is_err());
        pair.fw = image(hw, tid - 16, layout, b"MCRFSD37 MCRFPK05", 2048);
        pair.base = Some(pair.fw.clone());
        assert!(build(&pair).is_err());
    }
    for (hw, target_id, marker, spill) in [
        ("Heltec_t096", 0x5A00_9600, b"MCRFSD24", 98304),
        ("RAK_3401", 0x5A34_0100, b"MCRFSD24", 98304),
        ("Heltec_t096", 0x5A00_9610, b"MCRFSD37", 151552),
        ("RAK_3401", 0x5A34_0110, b"MCRFSD37", 151552),
        ("GAT562_30S_Mesh_Kit", 0x5A05_6210, b"MCRFSD37", 151552),
        ("Heltec_tower_v2", 0x5A00_0210, b"MCRFSD37", 151552),
    ] {
        let standard = image(hw, target_id, layout, marker, 2048);
        for (suffix, capacity) in [
            (b"MCRFPK04", 49152),
            (b"MCRFPK05", 69632),
            (b"MCRFLR20", 118784),
            (b"MCRFLR20", 172032),
        ] {
            let mut tags = marker.to_vec();
            tags.extend_from_slice(suffix);
            let tagged = image(hw, target_id, layout, &tags, 2048);
            let pair = signed(tagged.clone(), tagged.clone());
            let result = build_with_staging_limits(&pair, 24576, capacity, None);
            let eligible = spill == 151552
                && (suffix == b"MCRFLR20" || matches!(hw, "RAK_3401" | "Heltec_t096"));
            assert_eq!(result.is_ok(), eligible);
            assert!(build_with_staging_limits(&pair, 24576, spill, None).is_err());
            let mixed = signed(standard.clone(), tagged);
            assert!(build_with_staging_limits(&mixed, 24576, capacity, None).is_err());
            assert!(build(&mixed).is_err());
        }
        let matched = |opts: &BuildOpts| build_with_staging_limits(opts, 8192, spill, None);
        let make = |l| image(hw, target_id, l, marker, 2048);
        let mut o = signed(make(layout), make(layout));
        let built = matched(&o).unwrap();
        assert!(built.manifest.is_signed());
        let ordinary = build(&o).unwrap();
        assert_eq!(built.bytes, ordinary.bytes);
        assert_eq!(
            built.staging_capacity.unwrap() - ordinary.staging_capacity.unwrap(),
            8192 + spill
        );
        let unsigned = opts(make(layout), make(layout));
        let unsigned_build = build(&unsigned).unwrap();
        assert!(!unsigned_build.manifest.is_signed());
        assert!(motatool::verify(&unsigned_build.bytes).is_empty());
        assert_eq!(matched(&unsigned).unwrap().bytes, unsigned_build.bytes);
        assert!(motatool::verify(&built.bytes).is_empty());
        assert!(build_with_staging_limits(&o, 32768, spill, None).is_ok());
        if spill == 151552 {
            // With the 52 KiB Zephyr probe resident, GP37 lends only 24 pages.
            let middle = build_with_staging_limits(&o, 8192, 98304, None).unwrap();
            assert_eq!(middle.bytes, built.bytes);
            assert_eq!(
                built.staging_capacity.unwrap() - middle.staging_capacity.unwrap(),
                52 * 1024
            );
        } else {
            assert!(build_with_staging_limits(&o, 8192, 151552, None).is_err());
        }
        for (settings, preapp) in [
            (0, spill),
            (4096, spill),
            (8193, spill),
            (36864, spill),
            (8192, 45056),
            (8192, 65536),
            (8192, 94208),
            (8192, 98303),
            (8192, 98305),
            (8192, 151551),
            (8192, 151553),
        ] {
            assert!(build_with_staging_limits(&o, settings, preapp, None).is_err());
        }
        assert!(build_with_staging_limits(&o, 8192, spill, Some(2048)).is_err());
        o.force = true;
        assert!(matched(&o).is_err());
        o.force = false;
        o.inplace_memory = Some(0x9000);
        assert!(matched(&o).is_err());
        o.inplace_memory = None;
        o.patch_type = PatchType::Sequential;
        assert!(matched(&o).is_err());
        o.patch_type = PatchType::InPlace;
        for bad in [
            make(Nrf52Layout {
                app_base: NRF52_APP_BASE_S140_V7,
                ..layout
            }),
            make(Nrf52Layout { flags: 0, ..layout }),
            make(Nrf52Layout {
                flags: NRF52_LAYOUT_FLAG_QSPI,
                ..layout
            }),
            make(Nrf52Layout {
                flags: 0x30,
                ..layout
            }),
            image(hw, target_id, layout, b"MCRFSD23", 2048),
            image(
                hw,
                target_id,
                layout,
                if spill == 98304 {
                    b"MCRFSD37"
                } else {
                    b"MCRFSD24"
                },
                2048,
            ),
            image(hw, target_id, layout, marker, 712705),
            image(hw, 0x9841_1AC6, layout, marker, 2048),
            image("RAK4631", target_id, layout, marker, 2048),
            ensure_endf(&[1; 32], &ident()).0,
        ] {
            assert!(matched(&signed(bad.clone(), make(layout))).is_err());
            assert!(matched(&signed(make(layout), bad.clone())).is_err());
            assert!(matched(&signed(bad.clone(), bad)).is_err());
        }
        o.base = None;
        assert!(matched(&o).is_err());
    }
}

#[test]
fn unified_rak_uses_only_confirmed_qspi_for_container() {
    use motatool::build::build_with_staging;
    use motatool::endf::target_id_for_env;
    use motatool::format::{NRF52_LAYOUT_FLAG_AUTO_STORE, NRF52_LAYOUT_FLAG_HYBRID_RAM};

    let adaptive = NRF52_LAYOUT_FLAG_AUTO_STORE | NRF52_LAYOUT_FLAG_HYBRID_RAM;
    let make = |hw: &str, env: &str, flags: u8, salt: u8| {
        let layout = Nrf52Layout {
            app_base: NRF52_APP_BASE_S140_V7,
            linked_app_end: NRF52_APP_END,
            stage_ceiling: NRF52_APP_END,
            flags,
        };
        let mut body: Vec<u8> = (0_u32..2500)
            .flat_map(|i| {
                let seed = (i * 10 + u32::from(salt)).to_le_bytes();
                motatool::crypto::sha256(&seed)
            })
            .collect();
        body.extend_from_slice(&build_nrf52_layout(layout).unwrap());
        ensure_endf(
            &body,
            &FwIdent {
                target_id: target_id_for_env(env),
                hw_id: hw.into(),
                ..ident()
            },
        )
        .0
    };
    for (hw, env) in [
        ("RAK4631", "RAK_4631_repeater_unified_lora_ota"),
        ("RAK_3401", "RAK_3401_repeater_unified_lora_ota"),
    ] {
        let mut o = opts(make(hw, env, adaptive, 1), make(hw, env, adaptive, 2));
        // A large delta exceeds retained RAM plus the last internal page.
        let span = NRF52_APP_END - NRF52_APP_BASE_S140_V7 - NRF52_INPLACE_SEGMENT;
        o.inplace_memory = Some(span);
        assert!(build(&o)
            .err()
            .unwrap()
            .to_string()
            .contains("hybrid flash/RAM"));
        let large = build_with_staging(&o, 0, Some(2048)).unwrap();
        assert_eq!(large.inplace_memory, Some(span));
        assert!(build_with_staging(&o, 0, Some(100)).is_err());
        assert!(build_with_staging(&o, 0, Some(2047)).is_err());
        assert!(build_with_staging(&o, 4096, Some(2048)).is_err());
        o.inplace_memory = Some(span + NRF52_INPLACE_SEGMENT);
        assert!(build_with_staging(&o, 0, Some(2048)).is_err());
        o.inplace_memory = None;
        assert_eq!(
            build(&o).unwrap().bytes,
            build_with_staging(&o, 0, Some(2048)).unwrap().bytes
        );
        o.force = true;
        assert!(build_with_staging(&o, 0, Some(2048)).is_err());
        o.force = false;
        o.patch_type = PatchType::Sequential;
        assert!(build_with_staging(&o, 0, Some(2048)).is_err());
        o.patch_type = PatchType::InPlace;
        for bad in [
            make(hw, env, 0, 2),
            make(hw, "other", adaptive, 2),
            make("other", env, adaptive, 2),
            vec![0; 10],
        ] {
            o.base = Some(bad);
            assert!(build_with_staging(&o, 0, Some(2048)).is_err());
        }
        o.base = None;
        assert!(build_with_staging(&o, 0, Some(2048)).is_err());
    }
}

#[test]
fn signed_upkr_uses_the_installed_layout_on_internal_sd_and_qspi() {
    use motatool::format::{NRF52_LAYOUT_FLAG_QSPI, NRF52_LAYOUT_FLAG_SD};
    for flags in [0, NRF52_LAYOUT_FLAG_SD, NRF52_LAYOUT_FLAG_QSPI] {
        let layout = Nrf52Layout {
            app_base: NRF52_APP_BASE_S140_V7,
            linked_app_end: NRF52_APP_END,
            stage_ceiling: NRF52_APP_END,
            flags,
        };
        let a = image_with_layout(0x2000, layout, 1);
        let b = image_with_layout(0x2100, layout, 2);
        let mut pair = opts(b, a);
        let plain = build(&pair).unwrap();
        pair.patch_type = PatchType::InPlaceUpkr;
        let has_upkr = std::process::Command::new("upkr")
            .arg("--help")
            .output()
            .is_ok();
        if has_upkr {
            let unsigned = build(&pair).unwrap();
            assert_eq!(unsigned.manifest.codec_id, 3);
            assert!(!unsigned.manifest.is_signed());
            assert_eq!(unsigned.inplace_memory, plain.inplace_memory);
            assert_eq!(unsigned.manifest.image_hash, plain.manifest.image_hash);
            assert!(motatool::verify(&unsigned.bytes).is_empty());
        }
        pair.sign_seed = Some([9; 32]);
        if has_upkr {
            let packed = build(&pair).unwrap();
            assert_eq!(packed.manifest.codec_id, 3);
            assert_eq!(packed.inplace_memory, plain.inplace_memory);
            assert_eq!(packed.manifest.image_hash, plain.manifest.image_hash);
            assert!(motatool::verify(&packed.bytes).is_empty());
        }
        pair.force = true;
        assert!(build(&pair).is_err());
        pair.force = false;
        pair.base = None;
        assert!(build(&pair).is_err());
    }
}
