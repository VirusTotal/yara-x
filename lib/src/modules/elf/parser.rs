use std::collections::BTreeMap;
use std::mem;
use std::ops::Range;

use nom::bytes::complete::take;
use nom::combinator::{iterator, map, map_res, verify};
use nom::multi::count;
use nom::number::Endianness;
use nom::number::complete::{le_u32, u8, u16, u32, u64};
use nom::{Err, IResult, Parser};
use num_derive::FromPrimitive;
use num_traits::FromPrimitive;
use protobuf::EnumOrUnknown;

use crate::modules::protos::elf;

#[repr(u8)]
#[derive(FromPrimitive)]
enum Class {
    Elf32 = 0x01,
    Elf64 = 0x02,
}

/// An ELF file parser.
pub struct ElfParser {
    result: elf::ELF,
    endianness: Endianness,
    class: Class,
}

impl ElfParser {
    /// Creates a new parser for ELF files.
    pub fn new() -> Self {
        Self {
            result: elf::ELF::default(),
            endianness: Endianness::Native,
            class: Class::Elf32,
        }
    }

    /// Parses an ELF file and produces a [`elf::ELF`] protobuf containing
    /// metadata extracted from the file.
    pub fn parse<'a>(
        &mut self,
        elf: &'a [u8],
    ) -> Result<elf::ELF, Err<nom::error::Error<&'a [u8]>>> {
        // Parse the ELF identifier.
        let (
            remainder,
            (
                _,
                class,
                data_encoding,
                _version,
                osabi,
                _abi_version,
                _padding,
                _nident,
            ),
        ) = (
            // Magic must be 0x7f 0x45 (E) 0x4c (L) 0x46 (F).
            verify(le_u32, |magic| *magic == 0x464C457F),
            // Class must be either ELF_CLASS_32 or ELF_CLASS_64.
            verify(u8, |c| {
                *c == Self::ELF_CLASS_32 || *c == Self::ELF_CLASS_64
            })
            .map_opt(Class::from_u8),
            // Data encoding must be either ELF_DATA_2LSB or ELF_DATA_2MSB
            verify(u8, |d| {
                *d == Self::ELF_DATA_2LSB || *d == Self::ELF_DATA_2MSB
            }),
            u8, // version
            map(u8, |b| EnumOrUnknown::<elf::OsAbi>::from_i32(b as i32)), // osabi
            u8,            // abi version
            take(6_usize), // padding
            u8,            // nident
        )
            .parse(elf)?;

        match data_encoding {
            Self::ELF_DATA_2LSB => {
                self.endianness = Endianness::Little;
            }
            Self::ELF_DATA_2MSB => {
                self.endianness = Endianness::Big;
            }
            // `data_encoding` has been verified to be valid.
            _ => unreachable!(),
        }

        self.class = class;
        self.result.osabi = Some(osabi);

        // Parse the executable header.
        let (_remainder, ehdr) = self.parse_ehdr()(remainder)?;

        self.result.type_ =
            Some(EnumOrUnknown::<elf::Type>::from_i32(ehdr.type_.into()));

        self.result.machine =
            Some(EnumOrUnknown::<elf::Machine>::from_i32(ehdr.machine.into()));

        self.result.sh_offset = Some(ehdr.sh_offset as i64);
        self.result.sh_entry_size = Some(ehdr.sh_entry_size.into());
        self.result.ph_offset = Some(ehdr.ph_offset as i64);
        self.result.ph_entry_size = Some(ehdr.ph_entry_size.into());
        self.result.number_of_sections = Some(ehdr.sh_entry_count.into());
        self.result.number_of_segments = Some(ehdr.ph_entry_count.into());

        let segments = self.parse_segments(&ehdr, elf);
        let sections = self.parse_sections(&ehdr, elf);
        let mut load_map = None;

        for s in segments.iter().flatten() {
            let mut segment = elf::Segment::new();
            segment.flags = Some(s.flags);
            segment.offset = Some(s.offset as i64);
            segment.virtual_address = Some(s.virt_addr as i64);
            segment.physical_address = Some(s.phys_addr as i64);
            segment.file_size = Some(s.file_size as i64);
            segment.memory_size = Some(s.mem_size as i64);
            segment.alignment = Some(s.alignment as i64);
            segment.flags = Some(s.flags);
            segment.type_ = Some(EnumOrUnknown::<elf::SegmentType>::from_i32(
                s.type_ as i32,
            ));

            self.result.segments.push(segment);

            if s.type_ == Self::ELF_PT_DYNAMIC
                && self.result.dynamic.len() < Self::MAX_DYNAMIC_ENTRIES
            {
                let load_map = load_map.get_or_insert_with(|| {
                    LoadMap::from_segments(
                        segments.as_deref().unwrap_or(&[]),
                        elf.len(),
                    )
                });
                let rem =
                    Self::MAX_DYNAMIC_ENTRIES - self.result.dynamic.len();
                self.result.dynamic.extend(self.parse_dyn_entries(
                    elf,
                    load_map,
                    s,
                    rem,
                ));
            }
        }

        self.result.dynamic_section_entries =
            Some(self.result.dynamic.len().try_into().unwrap());

        // Compute the entry point before checking whether the section table
        // was parsed: for executables and shared objects it depends only on
        // the segments, so a missing or bogus section table must not prevent
        // the entry point from being resolved.
        if let Some(elf_type) = self.result.type_
            && ehdr.entry_point != 0
        {
            self.result.entry_point = Self::rva_to_offset(
                elf_type,
                segments.as_deref().unwrap_or(&[]),
                sections.as_deref().unwrap_or(&[]),
                &mut load_map,
                elf.len(),
                ehdr.entry_point,
            )
            .map(|offset| offset as i64)
        }

        let sections = match sections {
            Some(sections) => sections,
            None => return Ok(mem::take(&mut self.result)),
        };

        // Find the `.shstrtab` section, which is the section that contains
        // the section names. The `ehdr.sh_str_table_index` field contains the
        // index for that section in the section table.
        let shstrtab = sections.get(ehdr.sh_str_tab_index as usize);
        let mut total_name_bytes = 0usize;

        for s in sections.iter() {
            let mut section = elf::Section::new();

            section.flags = Some(s.flags as i64);
            section.address = Some(s.addr as i64);
            section.size = Some(s.size as i64);
            section.offset = Some(s.offset as i64);
            if total_name_bytes < Self::MAX_TOTAL_NAME_BYTES
                && let Some(name) = Self::parse_name(
                    elf,
                    shstrtab,
                    s.name,
                    Self::MAX_SECTION_NAME_LEN,
                )
            {
                total_name_bytes = total_name_bytes.saturating_add(name.len());
                section.name = Some(name);
            }
            section.type_ = Some(EnumOrUnknown::<elf::SectionType>::from_i32(
                s.type_ as i32,
            ));

            self.result.sections.push(section);
        }

        // Find the `.symtab` section and parse the symbol table.
        self.result.symtab.extend(self.parse_sym_table(
            elf,
            sections.as_slice(),
            &mut total_name_bytes,
            |section| section.type_ == Self::ELF_SHT_SYMTAB,
        ));

        self.result.symtab_entries =
            Some(self.result.symtab.len().try_into().unwrap());

        // Find the `.dynsym` section and parse the dynamic linking symbols.
        self.result.dynsym.extend(self.parse_sym_table(
            elf,
            sections.as_slice(),
            &mut total_name_bytes,
            |section| section.type_ == Self::ELF_SHT_DYNSYM,
        ));

        self.result.dynsym_entries =
            Some(self.result.dynsym.len().try_into().unwrap());

        Ok(mem::take(&mut self.result))
    }
}

impl ElfParser {
    const ELF_CLASS_32: u8 = 0x01;
    // 32-bit ELF file
    const ELF_CLASS_64: u8 = 0x02;
    // 64-bit ELF file
    const ELF_DATA_2LSB: u8 = 0x01;
    const ELF_DATA_2MSB: u8 = 0x02;
    const ELF_PT_LOAD: u32 = 0x01;
    const ELF_PT_DYNAMIC: u32 = 0x02;
    const ELF_PF_W: u32 = 0x02;
    const ELF_SHN_LORESERVE: u16 = 0xFF00;
    const ELF_DT_NULL: u64 = 0;
    const ELF_SHT_NULL: u32 = 0;
    const ELF_SHT_SYMTAB: u32 = 2;
    const ELF_SHT_NOBITS: u32 = 8;
    const ELF_SHT_DYNSYM: u32 = 11;

    pub(crate) const MAX_SECTION_NAME_LEN: usize = 1024;
    pub(crate) const MAX_SYM_NAME_LEN: usize = 4096;
    pub(crate) const MAX_SYMBOLS: usize = 200_000;
    pub(crate) const MAX_TOTAL_NAME_BYTES: usize = 32 * 1024 * 1024;
    pub(crate) const MAX_DYNAMIC_ENTRIES: usize = 10_000;

    /// Parses an offset or address.
    ///
    /// The size of an offset or address in an ELF file depends on the class
    /// of file. It is an `u32` in 32-bits ELF files, and `u64` in 64-bits
    /// files. This parser consumes an `u32` while parsing 32-bits files, but
    /// always returns the value as an `u64`.
    fn off_or_addr(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], u64> + '_ {
        move |input: &[u8]| {
            let (remainder, value) = match self.class {
                Class::Elf32 => map_res(u32(self.endianness), |value| {
                    Ok::<u64, nom::error::Error<&[u8]>>(value as u64)
                })
                .parse(input)?,
                Class::Elf64 => u64(self.endianness).parse(input)?,
            };
            Ok((remainder, value))
        }
    }

    fn rva_to_offset(
        elf_type: EnumOrUnknown<elf::Type>,
        segments: &[Phdr],
        sections: &[Shdr],
        load_map: &mut Option<LoadMap>,
        file_len: usize,
        rva: u64,
    ) -> Option<u64> {
        match elf_type.enum_value() {
            // Executables (`ET_EXEC`) and shared libraries / PIE executables
            // (`ET_DYN`) are execution-view files mapped by the loader using
            // `PT_LOAD` program headers; section headers are optional and may
            // be stripped. Reuse the loader-order `LoadMap` so overlapping
            // mappings, zero-filled `.bss` tails, and file bounds match
            // runtime mapping semantics.
            Ok(elf::Type::ET_EXEC) | Ok(elf::Type::ET_DYN) => load_map
                .get_or_insert_with(|| {
                    LoadMap::from_segments(segments, file_len)
                })
                .translate(rva)
                .map(|offset| offset as u64),
            // Other ELF types (primarily `ET_REL` relocatable object files)
            // are linking-view files without program headers, so translate
            // through the section headers instead.
            _ => sections
                .iter()
                .filter(|s| {
                    s.type_ != Self::ELF_SHT_NOBITS
                        && s.type_ != Self::ELF_SHT_NULL
                })
                .find(|s| {
                    s.addr_range().is_some_and(|range| range.contains(&rva))
                })
                .and_then(|s| s.offset.checked_add(rva - s.addr))
                .filter(|&offset| offset < file_len as u64),
        }
    }

    fn parse_segments(&self, ehdr: &Ehdr, input: &[u8]) -> Option<Vec<Phdr>> {
        let offset = usize::try_from(ehdr.ph_offset).ok()?;
        input.get(offset..).and_then(|segments| {
            count(self.parse_phdr(), ehdr.ph_entry_count as usize)
                .parse(segments)
                .map(|(_, segments)| segments)
                .ok()
        })
    }

    fn parse_sections(&self, ehdr: &Ehdr, input: &[u8]) -> Option<Vec<Shdr>> {
        // If the number of sections is greater than or equal to
        // ELF_SHN_LORESERVE the header is probably corrupt, skip parsing the
        // section table.
        if ehdr.sh_entry_count >= Self::ELF_SHN_LORESERVE {
            return None;
        }

        let offset = usize::try_from(ehdr.sh_offset).ok()?;
        input.get(offset..).and_then(|sections| {
            count(self.parse_shdr(), ehdr.sh_entry_count as usize)
                .parse(sections)
                .map(|(_, sections)| sections)
                .ok()
        })
    }

    fn parse_ehdr(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], Ehdr> + '_ {
        move |input: &[u8]| {
            let remainder: &[u8];
            let mut ehdr = Ehdr::default();
            (
                remainder,
                (
                    ehdr.type_,
                    ehdr.machine,
                    ehdr.version,
                    ehdr.entry_point,
                    ehdr.ph_offset,
                    ehdr.sh_offset,
                    ehdr.flags,
                    ehdr.header_size,
                    ehdr.ph_entry_size,
                    ehdr.ph_entry_count,
                    ehdr.sh_entry_size,
                    ehdr.sh_entry_count,
                    ehdr.sh_str_tab_index,
                ),
            ) = (
                u16(self.endianness), // type
                u16(self.endianness), // machine
                u32(self.endianness), // version
                self.off_or_addr(),   // entry
                self.off_or_addr(),   // ph_offset
                self.off_or_addr(),   // sh_offset
                u32(self.endianness), // flags
                u16(self.endianness), // header_size,
                u16(self.endianness), // ph_entry_size
                u16(self.endianness), // ph_entry_count
                u16(self.endianness), // sh_entry_size
                u16(self.endianness), // sh_entry_count
                u16(self.endianness), // sh_str_table_index
            )
                .parse(input)?;

            Ok((remainder, ehdr))
        }
    }

    fn parse_shdr(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], Shdr> + '_ {
        move |input: &[u8]| {
            let remainder: &[u8];
            let mut shdr = Shdr::default();
            (
                remainder,
                (
                    shdr.name,
                    shdr.type_,
                    shdr.flags,
                    shdr.addr,
                    shdr.offset,
                    shdr.size,
                    shdr.link,
                    shdr.info,
                    _,
                    shdr.entry_size,
                ),
            ) = (
                u32(self.endianness), // name
                u32(self.endianness), // type
                self.off_or_addr(),   // flags
                self.off_or_addr(),   // addr
                self.off_or_addr(),   // offset
                self.off_or_addr(),   // size
                u32(self.endianness), // link
                u32(self.endianness), // info
                self.off_or_addr(),   // align
                self.off_or_addr(),   // entry_size
            )
                .parse(input)?;

            Ok((remainder, shdr))
        }
    }

    fn parse_phdr(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], Phdr> + '_ {
        move |input: &[u8]| match self.class {
            Class::Elf32 => self.parse_phdr32()(input),
            Class::Elf64 => self.parse_phdr64()(input),
        }
    }

    fn parse_phdr32(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], Phdr> + '_ {
        move |input: &[u8]| {
            let remainder: &[u8];
            let mut phdr = Phdr::default();
            (
                remainder,
                (
                    phdr.type_,
                    phdr.offset,
                    phdr.virt_addr,
                    phdr.phys_addr,
                    phdr.file_size,
                    phdr.mem_size,
                    phdr.flags,
                    phdr.alignment,
                ),
            ) = (
                u32(self.endianness),                    // type_
                map(u32(self.endianness), |v| v.into()), // offset
                map(u32(self.endianness), |v| v.into()), // virt_addr
                map(u32(self.endianness), |v| v.into()), // phys_addr
                map(u32(self.endianness), |v| v.into()), // file_size
                map(u32(self.endianness), |v| v.into()), // mem_size
                u32(self.endianness),                    // flags
                map(u32(self.endianness), |v| v.into()), // alignment
            )
                .parse(input)?;

            Ok((remainder, phdr))
        }
    }

    fn parse_phdr64(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], Phdr> + '_ {
        move |input: &[u8]| {
            let remainder: &[u8];
            let mut phdr = Phdr::default();
            (
                remainder,
                (
                    phdr.type_,
                    phdr.flags,
                    phdr.offset,
                    phdr.virt_addr,
                    phdr.phys_addr,
                    phdr.file_size,
                    phdr.mem_size,
                    phdr.alignment,
                ),
            ) = (
                u32(self.endianness), // type_
                u32(self.endianness), // flags
                u64(self.endianness), // offset
                u64(self.endianness), // virt_addr
                u64(self.endianness), // phys_addr
                u64(self.endianness), // file_size
                u64(self.endianness), // mem_size
                u64(self.endianness), // alignment
            )
                .parse(input)?;

            Ok((remainder, phdr))
        }
    }

    /// Parses a symbol table from a section that matches a predicate.
    ///
    /// This function receives the ELF data together with a slice of [`Shdr`]
    /// structures that describe the sections in the ELF. The first section for
    /// which the predicate functions returns true is considered as symbol
    /// table and parsed accordingly. The result is a vector of [`elf::Sym`]
    /// structures.
    fn parse_sym_table<P>(
        &self,
        elf: &[u8],
        sections: &[Shdr],
        total_name_bytes: &mut usize,
        predicate: P,
    ) -> Vec<elf::Sym>
    where
        P: FnMut(&&Shdr) -> bool,
    {
        let mut result = vec![];

        if let Some(symtab) = sections.iter().find(predicate)
            && let Some(range) = symtab.offset_range()
            && let Some(data) = elf.get(range)
        {
            let symtabstr = sections.get(symtab.link as usize);

            for s in iterator(data, self.parse_sym()).take(Self::MAX_SYMBOLS) {
                let mut sym = elf::Sym::new();
                if *total_name_bytes < Self::MAX_TOTAL_NAME_BYTES
                    && let Some(name) = Self::parse_name(
                        elf,
                        symtabstr,
                        s.name,
                        Self::MAX_SYM_NAME_LEN,
                    )
                {
                    *total_name_bytes =
                        total_name_bytes.saturating_add(name.len());
                    sym.name = Some(name);
                }
                sym.value = Some(s.value as i64);
                sym.size = Some(s.size as i64);
                sym.shndx = Some(s.shndx.into());

                sym.type_ = Some(EnumOrUnknown::<elf::SymType>::from_i32(
                    (s.info & 0x0f) as i32,
                ));

                sym.bind = Some(EnumOrUnknown::<elf::SymBind>::from_i32(
                    (s.info >> 4) as i32,
                ));

                sym.visibility =
                    Some(EnumOrUnknown::<elf::SymVisibility>::from_i32(
                        (s.other & 0x03) as i32,
                    ));

                result.push(sym);
            }
        }

        result
    }

    fn parse_sym(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], Sym> + '_ {
        move |input: &[u8]| match self.class {
            Class::Elf32 => self.parse_sym32()(input),
            Class::Elf64 => self.parse_sym64()(input),
        }
    }

    fn parse_sym32(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], Sym> + '_ {
        move |input: &[u8]| {
            let remainder: &[u8];
            let mut sym = Sym::default();
            (
                remainder,
                (
                    sym.name, sym.value, sym.size, sym.info, sym.other,
                    sym.shndx,
                ),
            ) = (
                u32(self.endianness),                    // name
                map(u32(self.endianness), |v| v.into()), // value
                map(u32(self.endianness), |v| v.into()), // size
                u8,                                      // info
                u8,                                      // other
                u16(self.endianness),                    // shndx
            )
                .parse(input)?;

            Ok((remainder, sym))
        }
    }

    fn parse_sym64(&self) -> impl FnMut(&[u8]) -> IResult<&[u8], Sym> + '_ {
        move |input: &[u8]| {
            let remainder: &[u8];
            let mut sym = Sym::default();
            (
                remainder,
                (
                    sym.name, sym.info, sym.other, sym.shndx, sym.value,
                    sym.size,
                ),
            ) = (
                u32(self.endianness), // name
                u8,                   // info
                u8,                   // other
                u16(self.endianness), // shndx
                u64(self.endianness), // value
                u64(self.endianness), // size
            )
                .parse(input)?;

            Ok((remainder, sym))
        }
    }

    /// Given the raw data for an ELF file, some [`Shdr`] structure that
    /// describes a section containing a string table, and the index of
    /// some string within the string table, returns the string.
    fn parse_name(
        elf: &[u8],
        str_table: Option<&Shdr>,
        str_idx: u32,
        max_len: usize,
    ) -> Option<String> {
        // Strictly speaking, the string table size is determined by the size
        // field in the `Shdr` structure. However, we don't use that field for
        // computing the string table size, and use all the data from the offset
        // indicated in `Shdr` until the end of the ELF file. Some files, like
        // 71adb87ee8ee76f32f54c70584ef14f67a4bc6f55df3f847c344726405927a1e
        // have an invalid size in `Shdr` even though they have a perfectly
        // valid string table.
        let offset = usize::try_from(str_table?.offset).ok()?;
        let str_table = elf.get(offset..elf.len())?;
        let str_idx = usize::try_from(str_idx).ok()?;
        let remaining = str_table.get(str_idx..)?;
        let bounded = &remaining[..remaining.len().min(max_len)];
        let str_bytes = match memchr::memchr(0, bounded) {
            Some(nul_pos) => &bounded[..nul_pos],
            None => bounded,
        };

        Some(String::from_utf8_lossy(str_bytes).into_owned())
    }

    /// Returns the slice where the dynamic table described by the `PT_DYNAMIC`
    /// segment `s` begins.
    ///
    /// At runtime the dynamic linker locates the dynamic table by `p_vaddr` in
    /// the memory image mapped from `PT_LOAD` segments and reads entries until
    /// `DT_NULL`, ignoring `PT_DYNAMIC`'s `p_offset` and `p_filesz`. We mirror
    /// that lookup via `load_map` and read up to `DT_NULL` (or EOF / cap).
    /// When no `PT_LOAD` segment backs `p_vaddr` (for example in stripped
    /// debuginfo files produced by `objcopy --only-keep-debug`, where
    /// `p_filesz` is 0, or in segment-less synthetic ELFs), we fall back to
    /// `p_offset` and `p_filesz` clamped at EOF instead of dropping the table.
    fn dyn_table<'a>(
        elf: &'a [u8],
        load_map: &LoadMap,
        s: &Phdr,
    ) -> Option<&'a [u8]> {
        match load_map.translate(s.virt_addr) {
            Some(offset) => elf.get(offset..),
            None => {
                let range = s.offset_range()?;
                elf.get(range.start..range.end.min(elf.len()))
            }
        }
    }

    fn parse_dyn_entries(
        &self,
        elf: &[u8],
        load_map: &LoadMap,
        s: &Phdr,
        max_entries: usize,
    ) -> Vec<elf::Dyn> {
        let mut result = vec![];

        if let Some(segment_data) = Self::dyn_table(elf, load_map, s) {
            // Parse tuples (tag, value) until the final marker with
            // tag == ELF_DT_NULL is found, or `max_entries` is reached.
            let tuples = iterator(
                segment_data,
                verify(
                    (
                        // tag (a.k.a type)
                        self.off_or_addr(),
                        // value
                        self.off_or_addr(),
                    ),
                    |(tag, _)| *tag != Self::ELF_DT_NULL,
                ),
            );

            for (tag, value) in tuples.take(max_entries) {
                let mut dyn_entry = elf::Dyn::new();
                dyn_entry.type_ =
                    Some(EnumOrUnknown::<elf::DynType>::from_i32(tag as i32));
                dyn_entry.val = Some(value as i64);
                result.push(dyn_entry);
            }
        }

        result
    }
}

/// Disjoint virtual-address-to-file-offset map built from `PT_LOAD` segments.
///
/// Each entry `start -> (end, file_offset)` covers `[start, end)` with
/// `start < end` and `file_offset + (end - start) <= file_len`. Segments are
/// applied in program-header table order so later mappings replace earlier
/// ones at overlapping addresses, matching loader semantics.
///
/// Each segment adds at most two intervals (itself plus at most one split
/// tail), so construction over `L` segments is `O(L log L)` amortized and each
/// lookup is `O(log L)`.
struct LoadMap(BTreeMap<u64, (u64, u64)>);

impl LoadMap {
    const PAGE_SIZE: u64 = 0x1000;
    const PAGE_MASK: u64 = Self::PAGE_SIZE - 1;

    fn page_align_up(addr: u64) -> u64 {
        let rem = addr & Self::PAGE_MASK;
        if rem == 0 {
            addr
        } else {
            addr.saturating_add(Self::PAGE_SIZE - rem)
        }
    }

    fn from_segments(segments: &[Phdr], file_len: usize) -> Self {
        let mut map = Self(BTreeMap::new());
        let file_len = file_len as u64;

        for s in segments {
            if s.type_ != ElfParser::ELF_PT_LOAD
                || (s.file_size == 0 && s.mem_size == 0)
            {
                continue;
            }

            // A pure-`.bss` segment (`p_filesz == 0, p_memsz > 0`) maps
            // anonymous zero-filled pages over `[start, end)`, clearing any
            // earlier file-backed mappings at those addresses.
            if s.file_size == 0 {
                if let Some(raw_mem_end) = s.virt_addr.checked_add(s.mem_size)
                {
                    let clear_start = s.virt_addr & !Self::PAGE_MASK;
                    let clear_end = Self::page_align_up(raw_mem_end);
                    if clear_start < clear_end {
                        map.clear_range(clear_start, clear_end);
                    }
                }
                continue;
            }

            let Some(raw_file_end) = s.virt_addr.checked_add(s.file_size)
            else {
                continue;
            };

            // The kernel maps file-backed segments at 4 KiB page boundaries
            // when `p_vaddr` and `p_offset` are congruent modulo PAGE_SIZE:
            // the start rounds down, and trailing bytes in the last page stay
            // file-backed unless `p_memsz > p_filesz` on a writable (`PF_W`)
            // segment zeroes them for `.bss`. On non-writable segments, the
            // kernel's zeroing of the partial page fails and leaves the file
            // bytes mapped through the end of that page.
            let page_off = s.virt_addr & Self::PAGE_MASK;
            let page_aligned = (s.offset & Self::PAGE_MASK) == page_off
                && s.offset >= page_off;

            let (map_vaddr, map_off) = if page_aligned {
                (s.virt_addr - page_off, s.offset - page_off)
            } else {
                (s.virt_addr, s.offset)
            };

            let is_writable = (s.flags & ElfParser::ELF_PF_W) != 0;
            let file_backed_end =
                if page_aligned && (s.mem_size <= s.file_size || !is_writable)
                {
                    Self::page_align_up(raw_file_end)
                } else {
                    raw_file_end
                };

            let mapped_len = file_len
                .checked_sub(map_off)
                .map_or(0, |avail| (file_backed_end - map_vaddr).min(avail));
            if mapped_len > 0 {
                map.insert(map_vaddr, map_vaddr + mapped_len, map_off);
            }

            // Clear any earlier mappings covered by this segment's zero-filled
            // `.bss` tail or beyond-EOF portion.
            if s.mem_size > s.file_size
                && let Some(raw_mem_end) = s.virt_addr.checked_add(s.mem_size)
            {
                let bss_start = map_vaddr + mapped_len;
                let bss_end = if page_aligned {
                    Self::page_align_up(raw_mem_end)
                } else {
                    raw_mem_end
                };
                if bss_end > bss_start {
                    map.clear_range(bss_start, bss_end);
                }
            }
        }

        map
    }

    fn clear_range(&mut self, start: u64, end: u64) {
        debug_assert!(start < end);

        let tail = if let Some((&prev_start, prev_val)) =
            self.0.range_mut(..start).next_back()
            && prev_val.0 > start
        {
            let (prev_end, prev_off) = *prev_val;
            prev_val.0 = start;
            (prev_end > end)
                .then(|| (end, (prev_end, prev_off + (end - prev_start))))
        } else {
            None
        };

        if let Some((tail_start, tail_val)) = tail {
            self.0.insert(tail_start, tail_val);
            return;
        }

        while let Some((&k, &(old_end, old_off))) =
            self.0.range(start..end).next()
        {
            self.0.remove(&k);
            if old_end > end {
                self.0.insert(end, (old_end, old_off + (end - k)));
                break;
            }
        }
    }

    fn insert(&mut self, start: u64, end: u64, file_off: u64) {
        self.clear_range(start, end);
        self.0.insert(start, (end, file_off));
    }

    fn translate(&self, vaddr: u64) -> Option<usize> {
        self.0
            .range(..=vaddr)
            .next_back()
            .and_then(|(&start, &(end, file_off))| {
                (vaddr < end).then(|| (file_off + (vaddr - start)) as usize)
            })
    }
}

/// ELF executable header.
#[derive(Default)]
struct Ehdr {
    type_: u16,
    machine: u16,
    version: u32,
    entry_point: u64,
    flags: u32,
    header_size: u16,
    sh_str_tab_index: u16,
    ph_offset: u64,
    ph_entry_size: u16,
    ph_entry_count: u16,
    sh_offset: u64,
    sh_entry_size: u16,
    sh_entry_count: u16,
}

/// ELF section header
#[derive(Default)]
struct Shdr {
    name: u32,
    type_: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    entry_size: u64,
}

impl Shdr {
    /// Returns the range that occupies the section within the ELF file.
    pub fn offset_range(&self) -> Option<Range<usize>> {
        let start = usize::try_from(self.offset).ok()?;
        let size = usize::try_from(self.size).ok()?;
        let end = start.checked_add(size)?;
        Some(start..end)
    }

    /// Returns the section's address range.
    pub fn addr_range(&self) -> Option<Range<u64>> {
        Some(self.addr..self.addr.checked_add(self.size)?)
    }
}

/// ELF program header
#[derive(Default)]
struct Phdr {
    type_: u32,
    flags: u32,
    offset: u64,
    virt_addr: u64,
    phys_addr: u64,
    file_size: u64,
    mem_size: u64,
    alignment: u64,
}

impl Phdr {
    /// Returns the range that occupies the segment within the ELF file.
    ///
    /// Uses saturating addition so an overflowing `file_size` ends at
    /// `usize::MAX`, letting callers clamp to `elf.len()` when reading up to
    /// EOF while still failing unclamped `slice::get` calls.
    pub fn offset_range(&self) -> Option<Range<usize>> {
        let start = usize::try_from(self.offset).ok()?;
        let size = usize::try_from(self.file_size).unwrap_or(usize::MAX);
        Some(start..start.saturating_add(size))
    }
}

/// ELF symbol
#[derive(Default)]
struct Sym {
    name: u32,
    value: u64,
    size: u64,
    info: u8,
    other: u8,
    shndx: u16,
}
