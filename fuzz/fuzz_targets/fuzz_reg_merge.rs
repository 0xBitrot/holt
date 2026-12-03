#![no_main]

use holt_vfs_core::{
    BoxOverlayIndex, FormatBufferError, KeyInfoClass, KeyValueInfoClass, RegKeyEntry,
    RegValueEntry, fold_utf16, format_key_info, format_value_info, merge_subkeys, merge_values,
};
use libfuzzer_sys::fuzz_target;

fn to_u16s(raw: &[u8]) -> Vec<u16> {
    raw.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }

    let parent: Vec<u16> = r"\REGISTRY\MACHINE\SOFTWARE\HOLTFUZZ"
        .encode_utf16()
        .collect();
    let mut idx = BoxOverlayIndex::new();
    if (data[0] & 1) != 0 {
        idx.mark_opaque(parent.clone());
    }

    let mut host_keys = Vec::new();
    let mut ov_keys = Vec::new();
    let mut host_vals = Vec::new();
    let mut ov_vals = Vec::new();

    let mut pos = 2usize;
    while pos + 4 <= data.len() {
        let flags = data[pos];
        let name_bytes = ((data[pos + 1] as usize) % 24) * 2;
        let extra_bytes = (data[pos + 2] as usize) % 32;
        let val_type = data[pos + 3] as u32;
        pos += 4;
        if pos + name_bytes + extra_bytes > data.len() {
            break;
        }
        let name = to_u16s(&data[pos..pos + name_bytes]);
        pos += name_bytes;
        let extra = data[pos..pos + extra_bytes].to_vec();
        pos += extra_bytes;

        if (flags & 0x04) != 0 {
            let mut full = parent.clone();
            full.push(b'\\' as u16);
            full.extend_from_slice(&fold_utf16(&name));
            idx.mark_tombstone(full);
        }
        if (flags & 0x08) != 0 {
            idx.mark_value_tombstone(parent.clone(), fold_utf16(&name));
        }

        let key_entry = RegKeyEntry {
            name: name.clone(),
            last_write_time: val_type as i64,
            title_index: val_type,
            class_name: to_u16s(&extra),
            subkeys: 1,
            max_name_len: name_bytes as u32,
            max_class_len: extra.len() as u32,
            values: 1,
            max_value_name_len: name_bytes as u32,
            max_value_data_len: extra.len() as u32,
        };
        let val_entry = RegValueEntry {
            name,
            title_index: val_type,
            value_type: val_type,
            data: extra,
        };

        if (flags & 1) != 0 {
            ov_keys.push(key_entry);
            ov_vals.push(val_entry);
        } else {
            host_keys.push(key_entry);
            host_vals.push(val_entry);
        }
    }

    let mut merged_keys = Vec::new();
    assert!(merge_subkeys(
        &ov_keys,
        &host_keys,
        &parent,
        &idx,
        &mut merged_keys
    ));

    let mut merged_vals = Vec::new();
    assert!(merge_values(
        &ov_vals,
        &host_vals,
        &parent,
        &idx,
        &mut merged_vals
    ));

    let buf_len = data[1] as usize;
    let mut out_buf = vec![0u8; buf_len];

    for entry in merged_keys.iter().take(4) {
        for nt_class in 0..=4 {
            if let Some(class) = KeyInfoClass::from_nt_class(nt_class) {
                match format_key_info(class, entry, &mut out_buf) {
                    Ok(written) => assert!((written as usize) <= out_buf.len()),
                    Err(FormatBufferError::BufferOverflow { written, required }) => {
                        assert!((written as usize) <= out_buf.len());
                        assert!(required >= written);
                    }
                    Err(FormatBufferError::BufferTooSmall { required }) => {
                        assert!(required as usize > out_buf.len() || out_buf.is_empty());
                    }
                    Err(FormatBufferError::ArithmeticOverflow) => {}
                }
            }
        }
    }

    for entry in merged_vals.iter().take(4) {
        for nt_class in 0..=4 {
            if let Some(class) = KeyValueInfoClass::from_nt_class(nt_class) {
                match format_value_info(class, entry, &mut out_buf) {
                    Ok(written) => assert!((written as usize) <= out_buf.len()),
                    Err(FormatBufferError::BufferOverflow { written, required }) => {
                        assert!((written as usize) <= out_buf.len());
                        assert!(required >= written);
                    }
                    Err(FormatBufferError::BufferTooSmall { required }) => {
                        assert!(required as usize > out_buf.len() || out_buf.is_empty());
                    }
                    Err(FormatBufferError::ArithmeticOverflow) => {}
                }
            }
        }
    }
});
