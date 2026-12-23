//! Linker-retention control; these branches earn no daemon coverage credit.

#[inline(never)]
pub fn retained(value: bool) -> u32 {
    if std::hint::black_box(value) { 3 } else { 5 }
}

#[inline(always)]
pub fn inlined(value: bool) -> u32 {
    if std::hint::black_box(value) { 7 } else { 11 }
}

#[inline(never)]
pub fn removed(value: bool) -> u32 {
    if std::hint::black_box(value) { 13 } else { 17 }
}
