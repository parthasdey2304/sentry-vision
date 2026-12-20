use eframe::egui::{self, Color32, CornerRadius, FontId, Margin, Stroke, Vec2};

// Microsoft PC Manager Fluent Dark palette
pub const WINDOW_BG: Color32 = Color32::from_rgb(22, 27, 34); // Outer frame & icon rail
pub const BG_DARK: Color32 = Color32::from_rgb(29, 34, 43); // Main rounded content sheet
pub const CARD_BG: Color32 = Color32::from_rgb(40, 46, 57); // Elevated soft slate card
pub const CARD_HOVER_BG: Color32 = Color32::from_rgb(49, 56, 70);
pub const PANEL_BG: Color32 = Color32::from_rgb(48, 55, 68);
pub const INPUT_BG: Color32 = Color32::from_rgb(31, 37, 46);
pub const BORDER_MUTED: Color32 = Color32::from_rgb(56, 64, 78);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(66, 75, 92);

pub const TEXT_PRIMARY: Color32 = Color32::WHITE; // Pure white high contrast
pub const TEXT_MUTED: Color32 = Color32::from_rgb(160, 170, 186); // Cool Fluent secondary gray

pub const ACCENT: Color32 = Color32::from_rgb(107, 213, 255); // Signature sky-blue #6BD5FF
pub const AMBER: Color32 = Color32::from_rgb(247, 201, 72); // Warnings / medium severity
pub const GREEN: Color32 = Color32::from_rgb(61, 214, 140); // Protected / clean
pub const RED: Color32 = Color32::from_rgb(255, 90, 95); // Threats / danger
pub const RED_BG: Color32 = Color32::from_rgb(58, 30, 34);
pub const BLACK: Color32 = Color32::from_rgb(12, 17, 23);

pub fn apply_pc_manager_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_DARK;
    visuals.panel_fill = WINDOW_BG;
    visuals.faint_bg_color = CARD_BG;
    visuals.extreme_bg_color = INPUT_BG;

    // Keep ALL widget text crisp white on dark slate!
    // In egui 0.31, `RichText::strong()` reads `widgets.active.fg_stroke.color`.
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = Stroke::new(1.0_f32, BLACK);

    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_MUTED);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = PANEL_BG;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = CARD_HOVER_BG;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = Color32::from_rgb(56, 65, 82);
    visuals.widgets.active.bg_stroke = Stroke::new(1.2_f32, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals.widgets.open.bg_fill = PANEL_BG;
    visuals.widgets.open.bg_stroke = Stroke::new(1.2_f32, ACCENT);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.open.corner_radius = CornerRadius::same(6);

    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 8.0);
    style.text_styles.insert(egui::TextStyle::Heading, FontId::proportional(19.0));
    style.text_styles.insert(egui::TextStyle::Body, FontId::proportional(13.0));
    style.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(11.5));
    ctx.set_style(style);
}

pub fn compact_card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, BORDER_MUTED))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 13))
}

pub fn accent_card_frame(accent: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(CARD_BG)
        .stroke(Stroke::new(1.5_f32, accent))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(16, 14))
}

pub fn threat_card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(RED_BG)
        .stroke(Stroke::new(1.5_f32, RED))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(15, 13))
}

pub fn primary_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(
        egui::RichText::new(label)
            .color(BLACK)
            .strong()
            .size(13.0),
    )
    .fill(ACCENT)
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(6))
}

pub fn subtle_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(
        egui::RichText::new(label)
            .color(TEXT_PRIMARY)
            .size(12.5),
    )
    .fill(Color32::from_rgb(52, 59, 72))
    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
    .corner_radius(CornerRadius::same(6))
}

pub fn success_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(
        egui::RichText::new(label)
            .color(BLACK)
            .strong()
            .size(12.0),
    )
    .fill(GREEN)
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(6))
}

pub fn danger_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(
        egui::RichText::new(label)
            .color(Color32::WHITE)
            .strong()
            .size(11.5),
    )
    .fill(RED)
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(6))
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let kb = bytes as f64 / 1024.0;
    if kb < 1024.0 {
        return format!("{kb:.0}KB");
    }
    let mb = kb / 1024.0;
    if mb < 1024.0 {
        return format!("{mb:.0}MB");
    }
    format!("{:.1}GB", mb / 1024.0)
}
