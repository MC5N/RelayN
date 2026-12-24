//! The OS counts UTF-16 units. Rust strings and GPUI glyph positions use UTF-8 bytes.
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

#[derive(Default, Clone)]
pub(super) struct Selection {
    pub anchor: usize,
    pub head: usize,
    pub marked: Option<Range<usize>>,
}

pub(super) fn to_utf16(s: &str, byte: usize) -> usize {
    s[..s.floor_char_boundary(byte.min(s.len()))]
        .encode_utf16()
        .count()
}

pub(super) fn from_utf16(s: &str, unit: usize) -> usize {
    let mut offset = 0;
    for (byte, character) in s.char_indices() {
        if offset + character.len_utf16() > unit {
            return byte;
        }
        offset += character.len_utf16();
    }
    s.len()
}

pub(super) fn bytes(s: &str, range: Range<usize>) -> Range<usize> {
    from_utf16(s, range.start.min(range.end))..from_utf16(s, range.start.max(range.end))
}

pub(super) fn units(s: &str, range: Range<usize>) -> Range<usize> {
    to_utf16(s, range.start)..to_utf16(s, range.end)
}

pub(super) fn previous(s: &str, index: usize) -> usize {
    let index = s.floor_char_boundary(index.min(s.len()));
    s[..index]
        .grapheme_indices(true)
        .next_back()
        .map_or(0, |(at, _)| at)
}

pub(super) fn next(s: &str, index: usize) -> usize {
    let index = s.floor_char_boundary(index.min(s.len()));
    index + s[index..].graphemes(true).next().map_or(0, str::len)
}

fn word_kind(grapheme: &str) -> u8 {
    let Some(character) = grapheme.chars().next() else {
        return 0;
    };
    if character.is_whitespace() {
        0
    } else if matches!(character as u32,
        0x1100..=0x11ff | 0x2e80..=0x2fff | 0x3000..=0x30ff
        | 0x3100..=0x31ff | 0x3400..=0x4dbf | 0x4e00..=0x9fff
        | 0xac00..=0xd7af | 0xf900..=0xfaff | 0x20000..=0x323af
    ) {
        2
    } else if character.is_alphanumeric() || character == '_' {
        1
    } else {
        3
    }
}

fn kind_before(s: &str, end: usize) -> (usize, u8) {
    let start = previous(s, end);
    (start, word_kind(&s[start..end]))
}

fn kind_after(s: &str, start: usize) -> (usize, u8) {
    let end = next(s, start);
    (end, word_kind(&s[start..end]))
}

pub(super) fn previous_word(s: &str, index: usize) -> usize {
    let mut position = s.floor_char_boundary(index.min(s.len()));
    if position == 0 {
        return 0;
    }
    let mut kind;
    (position, kind) = kind_before(s, position);
    while kind == 0 && position > 0 {
        (position, kind) = kind_before(s, position);
    }
    while position > 0 {
        let (start, previous_kind) = kind_before(s, position);
        if previous_kind != kind {
            break;
        }
        position = start;
    }
    position
}

pub(super) fn next_word(s: &str, index: usize) -> usize {
    let mut position = s.floor_char_boundary(index.min(s.len()));
    if position == s.len() {
        return position;
    }
    let (mut end, mut kind) = kind_after(s, position);
    position = end;
    while kind == 0 && position < s.len() {
        (end, kind) = kind_after(s, position);
        position = end;
    }
    while position < s.len() {
        let (end, following_kind) = kind_after(s, position);
        if following_kind != kind {
            break;
        }
        position = end;
    }
    position
}

fn input_line(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() || matches!(character, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                character
            }
        })
        .collect()
}

impl Selection {
    pub fn range(&self) -> Range<usize> {
        self.head.min(self.anchor)..self.head.max(self.anchor)
    }

    pub fn set(&mut self, range: Range<usize>) {
        self.anchor = range.start;
        self.head = range.end;
        self.marked = None;
    }

    pub fn go(&mut self, position: usize, extend: bool) {
        self.head = position;
        if !extend {
            self.anchor = position;
        }
        self.marked = None;
    }

    pub fn update(
        &mut self,
        text: &mut String,
        range: Option<Range<usize>>,
        replacement: &str,
        composition: bool,
        selected: Option<Range<usize>>,
    ) {
        let replacement = input_line(replacement);
        let replaced_range = range
            .map(|range| bytes(text, range))
            .or_else(|| self.marked.take())
            .unwrap_or_else(|| self.range());
        let start = replaced_range.start;
        text.replace_range(replaced_range, &replacement);
        let end = start + replacement.len();
        let selected = selected
            .map(|range| bytes(&replacement, range))
            .unwrap_or(replacement.len()..replacement.len());
        self.set(start + selected.start..start + selected.end);
        self.marked = (composition && end > start).then_some(start..end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chinese_composition_is_replaced_then_committed_once() {
        let mut text = "沪 😀 站".to_owned();
        let mut selection = Selection::default();
        selection.go("沪 😀 ".len(), false);
        selection.update(&mut text, None, "bei", true, Some(2..2));
        assert_eq!(units(&text, selection.range()), 7..7);
        selection.update(&mut text, None, "beijing", true, Some(7..7));
        assert_eq!(text, "沪 😀 beijing站");
        assert_eq!(units(&text, selection.marked.clone().unwrap()), 5..12);
        selection.update(&mut text, None, "北京", false, None);
        assert_eq!(text, "沪 😀 北京站");
        assert!(selection.marked.is_none());
        assert_eq!(units(&text, selection.range()), 7..7);
    }

    #[test]
    fn composition_cancel_and_native_range() {
        let mut text = "A😀B".to_owned();
        let mut selection = Selection::default();
        selection.update(&mut text, Some(1..3), "中国", false, None);
        assert_eq!(text, "A中国B");
        selection.update(&mut text, None, "pinyin", true, None);
        selection.update(&mut text, None, "", true, None);
        assert_eq!(text, "A中国B");
        assert_eq!(units(&text, selection.range()), 3..3);
        assert_eq!(bytes("😄", 1..999), 0..4);
    }

    #[test]
    fn control_word_moves_skip_spaces_and_group_chinese_words() {
        let text = "Alpha 变量123 + beta".to_owned();
        assert_eq!(previous_word(&text, text.len()), "Alpha 变量123 + ".len());
        assert_eq!(
            previous_word(&text, "Alpha 变量123 + ".len()),
            "Alpha 变量123 ".len()
        );
        assert_eq!(
            previous_word(&text, "Alpha 变量123 ".len()),
            "Alpha 变量".len()
        );
        assert_eq!(
            previous_word(&text, "Alpha 变量12".len()),
            "Alpha 变量".len()
        );
        assert_eq!(next_word(&text, 0), "Alpha".len());
        assert_eq!(next_word(&text, "Alpha".len()), "Alpha 变量".len());
        assert_eq!(previous_word(&text, usize::MAX), "Alpha 变量123 + ".len());
        assert_eq!(next_word(&text, usize::MAX), text.len());
    }

    #[test]
    fn moves_by_visible_characters_and_replaces_backwards_selection() {
        let mut text = "左👨‍👩‍👧‍👦e\u{301}右".to_string();
        let next_position = next(&text, "左".len());
        assert_eq!(previous(&text, next_position), "左".len());
        assert_eq!(
            next(&text, next_position),
            previous(&text, text.len() - "右".len()) + "e\u{301}".len()
        );
        let mut selection = Selection::default();
        selection.go(text.len() - "右".len(), false);
        selection.go("左".len(), true);
        selection.update(&mut text, None, "中\n文", false, None);
        assert_eq!(text, "左中 文右");
    }
}
