use std::cmp::{max, min};

/// Trait implemented by types that describe a PE section, specifically this
/// trait is implemented by [`crate::modules::protos::pe::Section`] and
/// [`crate::modules::pe::parser::Section`]. Allows generic implementations
/// of `rva_to_offset` and `offset_to_rva` that work for both types.
pub(crate) trait Section {
    fn virtual_address(&self) -> u32;
    fn virtual_size(&self) -> u32;
    fn raw_data_offset(&self) -> u32;
    fn raw_data_size(&self) -> u32;
}

fn align_section_offset(
    mut section_offset: u32,
    file_alignment: u32,
    section_alignment: u32,
) -> u32 {
    // According to the PE specification, file_alignment should
    // be a power of 2 between 512 and 64KB, inclusive. And the
    // default value is 512 (0x200). But PE files with lower values
    // (like 64, 32, and even 1) do exist in the wild and are
    // correctly handled by the Windows loader. For files with
    // very small values of file_alignment see:
    // http://www.phreedom.org/research/tinype/
    //
    // Also, according to Ero Carreras's pefile.py, file alignments
    // greater than 512, are actually ignored and 512 is used
    // instead.
    let file_alignment = min(file_alignment, 0x200);

    // Round down section_offset to a multiple of file_alignment.
    if let Some(rem) = section_offset.checked_rem(file_alignment) {
        section_offset -= rem;
    }

    if section_alignment >= 0x1000 {
        // Round section_offset down to sector size (512 bytes).
        section_offset = section_offset.saturating_sub(section_offset % 0x200);
    }

    section_offset
}

fn align_section_size(section_raw_size: u32, file_alignment: u32) -> u32 {
    if section_raw_size == 0 || file_alignment == 0 {
        return section_raw_size;
    }

    // The Windows PE loader rounds non-zero SizeOfRawData up to a multiple of
    // FileAlignment when mapping a section from disk. Cap the alignment to
    // 64KB (the PE specification maximum for FileAlignment).
    let align = min(file_alignment, 0x10000);
    match section_raw_size.checked_rem(align) {
        Some(0) => section_raw_size,
        Some(rem) => section_raw_size.saturating_add(align - rem),
        None => section_raw_size,
    }
}

/// Convert a relative virtual address (RVA) to a file offset.
///
/// An RVA is an offset relative to the base address of the executable
/// program. The PE format uses RVAs in multiple places and sometimes
/// is necessary to convert the RVA to a file offset.
pub(crate) fn rva_to_offset(
    rva: u32,
    sections: &[impl Section],
    file_alignment: u32,
    section_alignment: u32,
) -> Option<u32> {
    // Find the RVA for the section with the lowest RVA.
    let lowest_section_rva =
        sections.iter().map(|section| section.virtual_address()).min();

    // The target RVA is lower than the RVA of all sections, in such cases
    // the RVA is directly mapped to a file offset.
    if matches!(lowest_section_rva, Some(x) if rva < x) {
        return Some(rva);
    }

    let mut section_rva = 0;
    let mut section_offset = 0;
    let mut section_raw_size = 0;

    // Find the section that contains the target RVA. If there are multiple
    // sections that may contain the RVA, the last one is used.
    for s in sections.iter() {
        // In theory, we should use the section's virtual size while
        // checking if some RVA is within the section. In most cases
        // the virtual size is greater than the raw data size, but that's
        // not always the case. So we use the larger of the two values.
        //
        // Example:
        // db6a9934570fa98a93a979e7e0e218e0c9710e5a787b18c6948f2eedd9338984
        let aligned_raw_size =
            align_section_size(s.raw_data_size(), file_alignment);
        let size = max(s.virtual_size(), aligned_raw_size);
        let start = s.virtual_address();
        let end = start.saturating_add(size);

        // Check if the target RVA is within the boundaries of this
        // section, but only update `section_rva` with values
        // that are higher than the current one.
        if section_rva <= s.virtual_address() && (start..end).contains(&rva) {
            section_rva = s.virtual_address();
            section_offset = align_section_offset(
                s.raw_data_offset(),
                file_alignment,
                section_alignment,
            );
            section_raw_size = aligned_raw_size;
        }
    }

    // PE sections can have a raw (on disk) size smaller than their
    // in-memory size. In such cases, even though the RVA lays within
    // the boundaries of the section while in memory, the RVA doesn't
    // have an associated file offset.
    if rva.saturating_sub(section_rva) >= section_raw_size {
        return None;
    }

    let result = section_offset.saturating_add(rva - section_rva);

    // TODO
    // Make sure the resulting offset is within the file.
    //if result as usize >= self.data.len() {
    //    return None;
    //}

    Some(result)
}

/// Convert a file offset to a relative virtual address (RVA).
///
/// An RVA is an offset relative to the base address of the executable
/// program.
pub(crate) fn offset_to_rva(
    offset: u32,
    sections: &[impl Section],
    file_alignment: u32,
    section_alignment: u32,
) -> Option<u32> {
    // Find the offset for the section with the lowest offset. Sections with
    // raw_data_offset == 0 (such as .bss sections containing uninitialized
    // data) do not take space in the file and are ignored.
    let lowest_section_offset = sections
        .iter()
        .filter(|section| section.raw_data_offset() > 0)
        .map(|section| {
            align_section_offset(
                section.raw_data_offset(),
                file_alignment,
                section_alignment,
            )
        })
        .min();

    // The target offset is lower than the offset of all sections, in such
    // cases the offset is directly mapped to an RVA.
    if matches!(lowest_section_offset, Some(x) if offset < x) {
        return Some(offset);
    }

    let mut section_rva = 0;
    let mut section_offset = 0;
    let mut section_raw_size = 0;

    // Find the section that contains the target offset. If there are multiple
    // sections that may contain the offset, the last one is used.
    for s in sections.iter() {
        if s.raw_data_offset() == 0 {
            continue;
        }

        let start = align_section_offset(
            s.raw_data_offset(),
            file_alignment,
            section_alignment,
        );
        let end = start.saturating_add(s.raw_data_size());

        // Check if the target offset is within the boundaries of this
        // section, but only update `section_offset` with values
        // that are higher than the current one.
        if section_offset <= start && (start..end).contains(&offset) {
            section_rva = s.virtual_address();
            section_offset = start;
            section_raw_size = s.raw_data_size();
        }
    }

    if offset.saturating_sub(section_offset) >= section_raw_size {
        return None;
    }

    let result = section_rva.saturating_add(offset - section_offset);

    Some(result)
}

impl Section for crate::modules::protos::pe::Section {
    fn virtual_address(&self) -> u32 {
        self.virtual_address.unwrap_or_default()
    }

    fn virtual_size(&self) -> u32 {
        self.virtual_size.unwrap_or_default()
    }

    fn raw_data_offset(&self) -> u32 {
        self.raw_data_offset.unwrap_or_default()
    }

    fn raw_data_size(&self) -> u32 {
        self.raw_data_size.unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSection {
        va: u32,
        vsize: u32,
        raw_off: u32,
        raw_size: u32,
    }

    impl Section for MockSection {
        fn virtual_address(&self) -> u32 {
            self.va
        }
        fn virtual_size(&self) -> u32 {
            self.vsize
        }
        fn raw_data_offset(&self) -> u32 {
            self.raw_off
        }
        fn raw_data_size(&self) -> u32 {
            self.raw_size
        }
    }

    #[test]
    fn rva_to_offset_rounds_up_unaligned_raw_size() {
        let sections = [MockSection {
            va: 0x1000,
            vsize: 0x1000,
            raw_off: 0x200,
            raw_size: 0x10,
        }];
        // Windows maps SizeOfRawData rounded up to FileAlignment (0x200).
        assert_eq!(
            rva_to_offset(0x1040, &sections, 0x200, 0x1000),
            Some(0x240)
        );
        assert_eq!(
            rva_to_offset(0x11FF, &sections, 0x200, 0x1000),
            Some(0x3FF)
        );
        // Past the aligned raw size (0x200), still unmapped on disk.
        assert_eq!(rva_to_offset(0x1200, &sections, 0x200, 0x1000), None);
    }

    #[test]
    fn rva_to_offset_keeps_zero_raw_size_unmapped() {
        let sections = [MockSection {
            va: 0x1000,
            vsize: 0x1000,
            raw_off: 0x200,
            raw_size: 0,
        }];
        assert_eq!(rva_to_offset(0x1000, &sections, 0x200, 0x1000), None);
    }
}
