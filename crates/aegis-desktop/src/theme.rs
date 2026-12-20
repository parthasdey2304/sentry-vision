use eframe::egui::{self, Color32, CornerRadius, FontId, Margin, Stroke, Vec2};

pub const BG_DARK: Color32 = Color32::from_rgb(0, 0, 0); // Pure black #000000
pub const SIDEBAR_BG: Color32 = Color32::from_rgb(10, 12, 16); // Near-black sidebar
pub const CARD_BG: Color32 = Color32::from_rgb(18, 20, 26); // Crisp dark card
pub const PANEL_BG: Color32 = Color32::from_rgb(24, 28, 36);
pub const BORDER_MUTED: Color32 = Color32::from_rgb(56, 63, 76);
pub const TEXT_PRIMARY: Color32 = Color32::WHITE; // Pure white #FFFFFF
pub const TEXT_MUTED: Color32 = Color32::from_rgb(212, 218, 226); // Crisp light gray (high contrast)
pub const YELLOW: Color32 = Color32::from_rgb(255, 214, 10); // #FFD60A
pub const GREEN: Color32 = Color32::from_rgb(0, 230, 118); // #00E676
pub const RED: Color32 = Color32::from_rgb(255, 59, 48); // #FF3B30
pub const RED_BG: Color32 = Color32::from_rgb(38, 16, 18);
pub const BLACK: Color32 = Color32::from_rgb(0, 0, 0);

pub fn apply_neo_brutalist_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_DARK;
    visuals.panel_fill = BG_DARK;
    visuals.faint_bg_color = CARD_BG;
    visuals.extreme_bg_color = Color32::from_rgb(8, 10, 12);

    // Crucial: keep ALL text styles white on black backgrounds!
    // In egui 0.31, `RichText::strong()` reads `widgets.active.fg_stroke.color`.
    // Setting it to BLACK previously made every `.strong()` heading invisible!
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = YELLOW;
    visuals.selection.stroke = Stroke::new(1.0_f32, BLACK);

    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.5_f32, BORDER_MUTED);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(2);

    visuals.widgets.inactive.bg_fill = PANEL_BG;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.5_f32, BORDER_MUTED);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(2);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(36, 42, 54);
    visuals.widgets.hovered.bg_stroke = Stroke::new(2.0_f32, YELLOW);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(2);

    visuals.widgets.active.bg_fill = Color32::from_rgb(44, 52, 66);
    visuals.widgets.active.bg_stroke = Stroke::new(2.0_f32, YELLOW);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(2);

    visuals.widgets.open.bg_fill = PANEL_BG;
    visuals.widgets.open.bg_stroke = Stroke::new(2.0_f32, YELLOW);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.open.corner_radius = CornerRadius::same(2);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 9.0);
    style.text_styles.insert(
        egui::TextStyle::Heading,
        FontId::proportional(20.0),
    );
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::proportional(13.5),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        FontId::monospace(12.0),
    );
    ctx.set_style(style);
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD_BG)
        .stroke(Stroke::new(2.0_f32, BORDER_MUTED))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(16, 16))
}

pub fn accent_card_frame(accent: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(CARD_BG)
        .stroke(Stroke::new(2.0_f32, accent))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(16, 16))
}

pub fn threat_card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(RED_BG)
        .stroke(Stroke::new(2.0_f32, RED))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(16, 14))
}

pub fn primary_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(
        egui::RichText::new(label)
            .color(BLACK)
            .strong()
            .size(12.5),
    )
    .fill(YELLOW)
    .stroke(Stroke::new(2.0_f32, BLACK))
    .corner_radius(CornerRadius::same(2))
}

pub fn success_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(
        egui::RichText::new(label)
            .color(BLACK)
            .strong()
            .size(12.5),
    )
    .fill(GREEN)
    .stroke(Stroke::new(2.0_f32, BLACK))
    .corner_radius(CornerRadius::same(2))
}

pub fn danger_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(
        egui::RichText::new(label)
            .color(Color32::WHITE)
            .strong()
            .size(12.0),
    )
    .fill(RED)
    .stroke(Stroke::new(2.0_f32, BLACK))
    .corner_radius(CornerRadius::same(2))
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let kb = bytes as f64 / 1024.0;
    if kb < 1024.0 {
        return format!("{kb:.1} KB");
    }
    let mb = kb / 1024.0;
    if mb < 1024.0 {
        return format!("{mb:.2} MB");
    }
    format!("{:.2} GB", mb / 1024.0)
}
