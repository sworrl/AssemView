use crate::model::{InsnCategory, ThemeId, TokenKind};

#[derive(Debug, Clone, Copy)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    pub fn to_egui(self) -> egui::Color32 {
        egui::Color32::from_rgb(self.0, self.1, self.2)
    }

    pub fn to_ratatui(self) -> ratatui::style::Color {
        ratatui::style::Color::Rgb(self.0, self.1, self.2)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    #[allow(dead_code)]
    pub id: ThemeId,
    pub background: Rgb,
    pub panel_bg: Rgb,
    pub header_bg: Rgb,
    pub rip_row_bg: Rgb,
    pub selection_bg: Rgb,
    pub border: Rgb,
    pub text_primary: Rgb,
    pub text_muted: Rgb,
    pub address: Rgb,
    pub hex_bytes: Rgb,
    pub explanation: Rgb,
    pub changed_highlight: Rgb,
    pub flag_on: Rgb,
    pub flag_off: Rgb,
    pub register: Rgb,
    pub number: Rgb,
    pub symbol: Rgb,
    pub punctuation: Rgb,
    pub keyword: Rgb,
    pub badge_live: Rgb,
    pub badge_step: Rgb,
    pub badge_etw: Rgb,
    pub badge_paused: Rgb,
    pub cat_flow: Rgb,
    pub cat_call: Rgb,
    pub cat_move: Rgb,
    pub cat_math: Rgb,
    pub cat_bits: Rgb,
    pub cat_cmp: Rgb,
    pub cat_simd: Rgb,
    pub cat_stack: Rgb,
    pub cat_sys: Rgb,
    pub cat_nop: Rgb,
    pub cat_other: Rgb,
}

impl Theme {
    pub fn for_id(id: ThemeId) -> Self {
        match id {
            ThemeId::TokyoNight => Self::tokyo_night(),
            ThemeId::CatppuccinMocha => Self::catppuccin_mocha(),
            ThemeId::GruvboxDark => Self::gruvbox_dark(),
            ThemeId::Nord => Self::nord(),
            ThemeId::HighContrast => Self::high_contrast(),
        }
    }

    pub fn category_color(&self, cat: InsnCategory) -> Rgb {
        match cat {
            InsnCategory::ControlFlow => self.cat_flow,
            InsnCategory::CallRet => self.cat_call,
            InsnCategory::DataMove => self.cat_move,
            InsnCategory::Arithmetic => self.cat_math,
            InsnCategory::Bitwise => self.cat_bits,
            InsnCategory::Compare => self.cat_cmp,
            InsnCategory::SimdFloat => self.cat_simd,
            InsnCategory::Stack => self.cat_stack,
            InsnCategory::System => self.cat_sys,
            InsnCategory::Nop => self.cat_nop,
            InsnCategory::Other => self.cat_other,
        }
    }

    pub fn token_color(&self, kind: TokenKind) -> Rgb {
        match kind {
            TokenKind::Mnemonic(cat) => self.category_color(cat),
            TokenKind::Register => self.register,
            TokenKind::Number => self.number,
            TokenKind::Punctuation => self.punctuation,
            TokenKind::Decorator => self.text_muted,
            TokenKind::Keyword => self.keyword,
            TokenKind::Label => self.symbol,
            TokenKind::Text => self.text_primary,
        }
    }

    pub fn tokyo_night() -> Self {
        Self {
            id: ThemeId::TokyoNight,
            background: Rgb(19, 21, 31),
            panel_bg: Rgb(26, 29, 43),
            header_bg: Rgb(33, 37, 56),
            rip_row_bg: Rgb(44, 52, 84),
            selection_bg: Rgb(36, 42, 66),
            border: Rgb(56, 64, 96),
            text_primary: Rgb(214, 222, 245),
            text_muted: Rgb(118, 128, 162),
            address: Rgb(126, 138, 178),
            hex_bytes: Rgb(94, 106, 144),
            explanation: Rgb(168, 206, 184),
            changed_highlight: Rgb(255, 214, 102),
            flag_on: Rgb(158, 206, 106),
            flag_off: Rgb(86, 95, 137),
            register: Rgb(122, 162, 247),
            number: Rgb(255, 158, 100),
            symbol: Rgb(115, 218, 202),
            punctuation: Rgb(137, 221, 255),
            keyword: Rgb(187, 154, 247),
            badge_live: Rgb(158, 206, 106),
            badge_step: Rgb(224, 175, 104),
            badge_etw: Rgb(125, 207, 255),
            badge_paused: Rgb(247, 118, 142),
            cat_flow: Rgb(255, 117, 160),
            cat_call: Rgb(224, 175, 104),
            cat_move: Rgb(125, 207, 255),
            cat_math: Rgb(158, 206, 106),
            cat_bits: Rgb(115, 218, 202),
            cat_cmp: Rgb(255, 158, 100),
            cat_simd: Rgb(187, 154, 247),
            cat_stack: Rgb(122, 162, 247),
            cat_sys: Rgb(247, 118, 142),
            cat_nop: Rgb(104, 114, 150),
            cat_other: Rgb(192, 202, 245),
        }
    }

    pub fn catppuccin_mocha() -> Self {
        Self {
            id: ThemeId::CatppuccinMocha,
            background: Rgb(24, 24, 37),
            panel_bg: Rgb(30, 30, 46),
            header_bg: Rgb(40, 40, 61),
            rip_row_bg: Rgb(54, 58, 88),
            selection_bg: Rgb(46, 48, 72),
            border: Rgb(69, 71, 90),
            text_primary: Rgb(205, 214, 244),
            text_muted: Rgb(147, 153, 178),
            address: Rgb(137, 144, 173),
            hex_bytes: Rgb(108, 112, 134),
            explanation: Rgb(166, 227, 161),
            changed_highlight: Rgb(249, 226, 175),
            flag_on: Rgb(166, 227, 161),
            flag_off: Rgb(108, 112, 134),
            register: Rgb(137, 180, 250),
            number: Rgb(250, 179, 135),
            symbol: Rgb(148, 226, 213),
            punctuation: Rgb(137, 220, 235),
            keyword: Rgb(203, 166, 247),
            badge_live: Rgb(166, 227, 161),
            badge_step: Rgb(249, 226, 175),
            badge_etw: Rgb(137, 220, 235),
            badge_paused: Rgb(243, 139, 168),
            cat_flow: Rgb(243, 139, 168),
            cat_call: Rgb(249, 226, 175),
            cat_move: Rgb(137, 220, 235),
            cat_math: Rgb(166, 227, 161),
            cat_bits: Rgb(148, 226, 213),
            cat_cmp: Rgb(250, 179, 135),
            cat_simd: Rgb(203, 166, 247),
            cat_stack: Rgb(116, 199, 236),
            cat_sys: Rgb(235, 160, 172),
            cat_nop: Rgb(127, 132, 156),
            cat_other: Rgb(205, 214, 244),
        }
    }

    pub fn gruvbox_dark() -> Self {
        Self {
            id: ThemeId::GruvboxDark,
            background: Rgb(29, 32, 33),
            panel_bg: Rgb(40, 40, 40),
            header_bg: Rgb(50, 48, 47),
            rip_row_bg: Rgb(76, 68, 56),
            selection_bg: Rgb(60, 56, 54),
            border: Rgb(80, 73, 69),
            text_primary: Rgb(235, 219, 178),
            text_muted: Rgb(168, 153, 132),
            address: Rgb(146, 131, 116),
            hex_bytes: Rgb(124, 111, 100),
            explanation: Rgb(184, 187, 38),
            changed_highlight: Rgb(250, 189, 47),
            flag_on: Rgb(184, 187, 38),
            flag_off: Rgb(102, 92, 84),
            register: Rgb(131, 165, 152),
            number: Rgb(254, 128, 25),
            symbol: Rgb(142, 192, 124),
            punctuation: Rgb(189, 174, 147),
            keyword: Rgb(211, 134, 155),
            badge_live: Rgb(184, 187, 38),
            badge_step: Rgb(250, 189, 47),
            badge_etw: Rgb(131, 165, 152),
            badge_paused: Rgb(251, 73, 52),
            cat_flow: Rgb(251, 73, 52),
            cat_call: Rgb(250, 189, 47),
            cat_move: Rgb(131, 165, 152),
            cat_math: Rgb(184, 187, 38),
            cat_bits: Rgb(142, 192, 124),
            cat_cmp: Rgb(254, 128, 25),
            cat_simd: Rgb(211, 134, 155),
            cat_stack: Rgb(104, 157, 106),
            cat_sys: Rgb(251, 73, 52),
            cat_nop: Rgb(146, 131, 116),
            cat_other: Rgb(235, 219, 178),
        }
    }

    pub fn nord() -> Self {
        Self {
            id: ThemeId::Nord,
            background: Rgb(36, 41, 51),
            panel_bg: Rgb(46, 52, 64),
            header_bg: Rgb(59, 66, 82),
            rip_row_bg: Rgb(67, 76, 94),
            selection_bg: Rgb(59, 66, 82),
            border: Rgb(76, 86, 106),
            text_primary: Rgb(236, 239, 244),
            text_muted: Rgb(148, 160, 184),
            address: Rgb(129, 141, 166),
            hex_bytes: Rgb(107, 119, 144),
            explanation: Rgb(163, 190, 140),
            changed_highlight: Rgb(235, 203, 139),
            flag_on: Rgb(163, 190, 140),
            flag_off: Rgb(94, 106, 130),
            register: Rgb(129, 161, 193),
            number: Rgb(208, 135, 112),
            symbol: Rgb(143, 188, 187),
            punctuation: Rgb(136, 192, 208),
            keyword: Rgb(180, 142, 173),
            badge_live: Rgb(163, 190, 140),
            badge_step: Rgb(235, 203, 139),
            badge_etw: Rgb(136, 192, 208),
            badge_paused: Rgb(191, 97, 106),
            cat_flow: Rgb(191, 97, 106),
            cat_call: Rgb(235, 203, 139),
            cat_move: Rgb(136, 192, 208),
            cat_math: Rgb(163, 190, 140),
            cat_bits: Rgb(143, 188, 187),
            cat_cmp: Rgb(208, 135, 112),
            cat_simd: Rgb(180, 142, 173),
            cat_stack: Rgb(129, 161, 193),
            cat_sys: Rgb(216, 106, 118),
            cat_nop: Rgb(118, 128, 150),
            cat_other: Rgb(216, 222, 233),
        }
    }

    pub fn high_contrast() -> Self {
        Self {
            id: ThemeId::HighContrast,
            background: Rgb(8, 10, 14),
            panel_bg: Rgb(14, 17, 24),
            header_bg: Rgb(24, 29, 40),
            rip_row_bg: Rgb(42, 54, 88),
            selection_bg: Rgb(30, 38, 60),
            border: Rgb(90, 102, 132),
            text_primary: Rgb(250, 250, 255),
            text_muted: Rgb(165, 175, 200),
            address: Rgb(155, 170, 205),
            hex_bytes: Rgb(125, 135, 165),
            explanation: Rgb(150, 255, 170),
            changed_highlight: Rgb(255, 240, 80),
            flag_on: Rgb(100, 255, 140),
            flag_off: Rgb(105, 115, 140),
            register: Rgb(110, 195, 255),
            number: Rgb(255, 175, 80),
            symbol: Rgb(100, 255, 235),
            punctuation: Rgb(175, 235, 255),
            keyword: Rgb(225, 160, 255),
            badge_live: Rgb(100, 255, 140),
            badge_step: Rgb(255, 220, 85),
            badge_etw: Rgb(100, 235, 255),
            badge_paused: Rgb(255, 95, 125),
            cat_flow: Rgb(255, 90, 150),
            cat_call: Rgb(255, 215, 70),
            cat_move: Rgb(95, 225, 255),
            cat_math: Rgb(120, 255, 130),
            cat_bits: Rgb(95, 255, 220),
            cat_cmp: Rgb(255, 160, 65),
            cat_simd: Rgb(215, 145, 255),
            cat_stack: Rgb(115, 180, 255),
            cat_sys: Rgb(255, 85, 105),
            cat_nop: Rgb(135, 145, 170),
            cat_other: Rgb(240, 245, 255),
        }
    }
}
