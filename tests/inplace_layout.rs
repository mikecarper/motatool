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
    let make = |l| image_with_layout(2048, l, 3);
    let mut o = opts(make(layout), make(layout));
    let matched = |opts: &BuildOpts| build_with_staging_limits(opts, 8192, 65536, None);
    assert_eq!(matched(&o).unwrap().bytes, build(&o).unwrap().bytes);
    for (settings, preapp) in [
        (0, 65536),
        (4096, 65536),
        (36864, 65536),
        (8192, 45056),
        (8192, 65535),
        (8192, 65537),
    ] {
        assert!(build_with_staging_limits(&o, settings, preapp, None).is_err());
    }
    assert!(build_with_staging_limits(&o, 8192, 65536, Some(2048)).is_err());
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
        ensure_endf(&[1; 32], &ident()).0,
    ] {
        assert!(matched(&opts(bad.clone(), make(layout))).is_err());
        assert!(matched(&opts(make(layout), bad)).is_err());
    }
    o.base = None;
    assert!(matched(&o).is_err());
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
