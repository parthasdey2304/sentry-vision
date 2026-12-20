//! Crisp, resolution-independent vector icons drawn with `egui::Painter`.
//! Zero external font dependencies, zero missing-glyph boxes, minimal RAM,
//! identical rendering across Windows, Linux, and macOS.

use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, Stroke, Vec2};
use std::f32::consts::PI;

fn s(size: f32) -> f32 {
    size / 24.0
}

fn pt(rect: Rect, x: f32, y: f32) -> Pos2 {
    let sc = rect.width().min(rect.height()) / 24.0;
    let ox = rect.center().x - 12.0 * sc;
    let oy = rect.center().y - 12.0 * sc;
    Pos2::new(ox + x * sc, oy + y * sc)
}

fn stroke(rect: Rect, width: f32, color: Color32) -> Stroke {
    Stroke::new((width * s(rect.width().min(rect.height()))).max(1.0), color)
}

/// New AegisRust faceted cyan->emerald shield with white 'A' crest logo badge.
pub fn draw_logo_mark(painter: &egui::Painter, rect: Rect) {
    let sc = rect.width().min(rect.height()) / 24.0;
    // Rounded dark-navy squircle tile
    painter.rect_filled(
        rect,
        CornerRadius::same((5.0 * sc).max(3.0) as u8),
        Color32::from_rgb(16, 23, 36),
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same((5.0 * sc).max(3.0) as u8),
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(107, 213, 255, 130)),
        egui::StrokeKind::Inside,
    );
    // Shield outer polygon
    let outer = vec![
        pt(rect, 12.0, 3.6),
        pt(rect, 19.2, 6.4),
        pt(rect, 18.6, 12.6),
        pt(rect, 15.8, 17.5),
        pt(rect, 12.0, 20.6),
        pt(rect, 8.2, 17.5),
        pt(rect, 5.4, 12.6),
        pt(rect, 4.8, 6.4),
    ];
    painter.add(egui::Shape::convex_polygon(
        outer,
        Color32::from_rgb(56, 204, 232),
        Stroke::NONE,
    ));
    // Inner recessed dark core
    let inner = vec![
        pt(rect, 12.0, 5.7),
        pt(rect, 17.2, 7.8),
        pt(rect, 16.8, 12.4),
        pt(rect, 14.8, 16.0),
        pt(rect, 12.0, 18.3),
        pt(rect, 9.2, 16.0),
        pt(rect, 7.2, 12.4),
        pt(rect, 6.8, 7.8),
    ];
    painter.add(egui::Shape::convex_polygon(
        inner,
        Color32::from_rgb(15, 22, 34),
        Stroke::NONE,
    ));
    // Crisp white 'A' chevron + sky-blue bar + emerald dot
    let ast = stroke(rect, 1.9, Color32::WHITE);
    painter.line_segment([pt(rect, 9.2, 15.2), pt(rect, 12.0, 8.4)], ast);
    painter.line_segment([pt(rect, 12.0, 8.4), pt(rect, 14.8, 15.2)], ast);
    painter.line_segment(
        [pt(rect, 10.2, 13.0), pt(rect, 13.8, 13.0)],
        stroke(rect, 1.6, Color32::from_rgb(107, 213, 255)),
    );
    painter.circle_filled(
        pt(rect, 12.0, 16.2),
        0.9 * sc,
        Color32::from_rgb(52, 211, 153),
    );
}

/// Home house icon (filled when active, clean outline when inactive).
pub fn draw_home(painter: &egui::Painter, rect: Rect, color: Color32, filled: bool) {
    let roof = vec![pt(rect, 3.5, 11.2), pt(rect, 12.0, 3.5), pt(rect, 20.5, 11.2)];
    let body = Rect::from_two_pos(pt(rect, 6.0, 10.5), pt(rect, 18.0, 20.2));
    if filled {
        painter.add(egui::Shape::convex_polygon(roof, color, Stroke::NONE));
        painter.rect_filled(body, CornerRadius::same(2), color);
        let door = Rect::from_two_pos(pt(rect, 10.2, 14.4), pt(rect, 13.8, 20.4));
        painter.rect_filled(door, CornerRadius::same(1), Color32::from_rgb(22, 27, 34));
    } else {
        let st = stroke(rect, 1.8, color);
        painter.line_segment([pt(rect, 3.5, 11.2), pt(rect, 12.0, 3.8)], st);
        painter.line_segment([pt(rect, 12.0, 3.8), pt(rect, 20.5, 11.2)], st);
        painter.rect_stroke(body, CornerRadius::same(2), st, egui::StrokeKind::Middle);
        let door = Rect::from_two_pos(pt(rect, 10.2, 14.6), pt(rect, 13.8, 20.2));
        painter.rect_stroke(door, CornerRadius::same(1), st, egui::StrokeKind::Middle);
    }
}

/// Security shield icon (Protection).
pub fn draw_shield(painter: &egui::Painter, rect: Rect, color: Color32, filled: bool) {
    let pts = vec![
        pt(rect, 12.0, 2.8),
        pt(rect, 19.6, 5.8),
        pt(rect, 18.8, 12.8),
        pt(rect, 15.8, 18.0),
        pt(rect, 12.0, 21.0),
        pt(rect, 8.2, 18.0),
        pt(rect, 5.2, 12.8),
        pt(rect, 4.4, 5.8),
    ];
    if filled {
        painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
        let ck = stroke(rect, 2.0, Color32::from_rgb(22, 27, 34));
        painter.line_segment([pt(rect, 8.6, 12.2), pt(rect, 11.0, 14.6)], ck);
        painter.line_segment([pt(rect, 11.0, 14.6), pt(rect, 15.6, 9.6)], ck);
    } else {
        painter.add(egui::Shape::closed_line(pts, stroke(rect, 1.8, color)));
    }
}

/// Pie-chart icon (Storage).
pub fn draw_storage(painter: &egui::Painter, rect: Rect, color: Color32, filled: bool) {
    let st = stroke(rect, 1.75, color);
    let c = pt(rect, 11.4, 12.8);
    let r = 7.6 * s(rect.width().min(rect.height()));
    if filled {
        painter.circle_filled(c, r, color);
        let c_bg = Color32::from_rgb(22, 27, 34);
        painter.line_segment([c, Pos2::new(c.x, c.y - r - 1.0)], Stroke::new(2.0_f32, c_bg));
        painter.line_segment([c, Pos2::new(c.x + r + 1.0, c.y)], Stroke::new(2.0_f32, c_bg));
    } else {
        painter.circle_stroke(c, r, st);
        painter.line_segment([c, Pos2::new(c.x, c.y - r)], st);
        painter.line_segment([c, Pos2::new(c.x + r, c.y)], st);
    }
    // Detached top-right slice accent
    let off = pt(rect, 14.8, 8.6);
    painter.line_segment([off, pt(rect, 14.8, 3.8)], st);
    painter.line_segment([off, pt(rect, 19.6, 8.6)], st);
    let mut arc = Vec::new();
    for i in 0..=8 {
        let a = -PI * 0.5 + (PI * 0.5) * (i as f32 / 8.0);
        arc.push(Pos2::new(off.x + a.cos() * 4.8 * s(rect.width().min(rect.height())), off.y + a.sin() * 4.8 * s(rect.width().min(rect.height()))));
    }
    painter.add(egui::Shape::line(arc, st));
}

/// 2x2 rounded apps grid with tilted top-right tile (Apps / Processes).
pub fn draw_apps(painter: &egui::Painter, rect: Rect, color: Color32, filled: bool) {
    let st = stroke(rect, 1.7, color);
    let draw_box = |x1: f32, y1: f32, x2: f32, y2: f32| {
        let b = Rect::from_two_pos(pt(rect, x1, y1), pt(rect, x2, y2));
        if filled {
            painter.rect_filled(b, CornerRadius::same(2), color);
        } else {
            painter.rect_stroke(b, CornerRadius::same(2), st, egui::StrokeKind::Middle);
        }
    };
    draw_box(4.0, 12.8, 10.6, 19.4);
    draw_box(12.8, 12.8, 19.4, 19.4);
    draw_box(4.0, 4.4, 10.6, 11.0);
    let diamond = vec![
        pt(rect, 16.4, 3.2),
        pt(rect, 20.6, 7.4),
        pt(rect, 16.4, 11.6),
        pt(rect, 12.2, 7.4),
    ];
    if filled {
        painter.add(egui::Shape::convex_polygon(diamond, color, Stroke::NONE));
    } else {
        painter.add(egui::Shape::closed_line(diamond, st));
    }
}

/// Toolbox / briefcase icon (AI Tools).
pub fn draw_toolbox(painter: &egui::Painter, rect: Rect, color: Color32, filled: bool) {
    let st = stroke(rect, 1.75, color);
    let body = Rect::from_two_pos(pt(rect, 3.8, 7.6), pt(rect, 20.2, 19.6));
    let handle = Rect::from_two_pos(pt(rect, 9.0, 4.2), pt(rect, 15.0, 7.8));
    painter.rect_stroke(handle, CornerRadius::same(1), st, egui::StrokeKind::Middle);
    if filled {
        painter.rect_filled(body, CornerRadius::same(2), color);
        let bg = Color32::from_rgb(22, 27, 34);
        painter.line_segment([pt(rect, 3.8, 12.5), pt(rect, 20.2, 12.5)], Stroke::new(1.5_f32, bg));
        painter.rect_filled(Rect::from_two_pos(pt(rect, 10.6, 11.0), pt(rect, 13.4, 14.0)), CornerRadius::same(1), bg);
    } else {
        painter.rect_stroke(body, CornerRadius::same(2), st, egui::StrokeKind::Middle);
        painter.line_segment([pt(rect, 3.8, 12.5), pt(rect, 20.2, 12.5)], st);
        painter.rect_stroke(Rect::from_two_pos(pt(rect, 10.6, 11.2), pt(rect, 13.4, 14.0)), CornerRadius::same(1), st, egui::StrokeKind::Middle);
    }
}

/// Diagonal wrench icon (Restore / Vault & Startup).
pub fn draw_wrench(painter: &egui::Painter, rect: Rect, color: Color32) {
    let st = stroke(rect, 1.9, color);
    painter.line_segment([pt(rect, 5.2, 18.8), pt(rect, 13.8, 10.2)], st);
    painter.circle_stroke(pt(rect, 16.4, 7.6), 4.0 * s(rect.width().min(rect.height())), st);
    // Open jaw notch
    let bg = Color32::from_rgb(22, 27, 34);
    painter.line_segment([pt(rect, 16.8, 7.2), pt(rect, 20.6, 3.4)], Stroke::new(4.2 * s(rect.width().min(rect.height())), bg));
    painter.circle_filled(pt(rect, 5.2, 18.8), 1.4 * s(rect.width().min(rect.height())), color);
}

/// Robot / Agent icon (Agents / Activity & EDR).
pub fn draw_robot(painter: &egui::Painter, rect: Rect, color: Color32) {
    let st = stroke(rect, 1.7, color);
    // Antenna
    painter.line_segment([pt(rect, 12.0, 2.8), pt(rect, 12.0, 5.8)], st);
    painter.circle_filled(pt(rect, 12.0, 2.8), 1.3 * s(rect.width().min(rect.height())), color);
    // Head
    let head = Rect::from_two_pos(pt(rect, 5.5, 6.0), pt(rect, 18.5, 13.5));
    painter.rect_stroke(head, CornerRadius::same(3), st, egui::StrokeKind::Middle);
    painter.circle_filled(pt(rect, 9.4, 9.8), 1.15 * s(rect.width().min(rect.height())), color);
    painter.circle_filled(pt(rect, 14.6, 9.8), 1.15 * s(rect.width().min(rect.height())), color);
    // Shoulders/torso
    let torso = Rect::from_two_pos(pt(rect, 6.5, 15.2), pt(rect, 17.5, 20.4));
    painter.rect_stroke(torso, CornerRadius::same(2), st, egui::StrokeKind::Middle);
    painter.circle_filled(pt(rect, 12.0, 17.8), 1.4 * s(rect.width().min(rect.height())), color);
}

/// Gear icon (Settings).
pub fn draw_settings(painter: &egui::Painter, rect: Rect, color: Color32) {
    let sc = s(rect.width().min(rect.height()));
    let c = pt(rect, 12.0, 12.0);
    let st = stroke(rect, 1.75, color);
    painter.circle_stroke(c, 5.5 * sc, st);
    painter.circle_stroke(c, 2.5 * sc, st);
    for i in 0..8 {
        let a = i as f32 * PI * 0.25;
        let p1 = Pos2::new(c.x + a.cos() * 5.8 * sc, c.y + a.sin() * 5.8 * sc);
        let p2 = Pos2::new(c.x + a.cos() * 8.4 * sc, c.y + a.sin() * 8.4 * sc);
        painter.line_segment([p1, p2], stroke(rect, 2.3, color));
    }
}

/// Chat/person icon (Feedback / About).
pub fn draw_feedback(painter: &egui::Painter, rect: Rect, color: Color32) {
    let st = stroke(rect, 1.65, color);
    // Person left
    painter.circle_stroke(pt(rect, 7.6, 9.4), 2.5 * s(rect.width().min(rect.height())), st);
    let body = vec![pt(rect, 3.8, 19.6), pt(rect, 4.6, 15.2), pt(rect, 10.6, 15.2), pt(rect, 11.4, 19.6)];
    painter.add(egui::Shape::line(body, st));
    // Speech bubble top-right
    let bubble = Rect::from_two_pos(pt(rect, 11.6, 4.2), pt(rect, 20.6, 11.2));
    painter.rect_stroke(bubble, CornerRadius::same(2), st, egui::StrokeKind::Middle);
    painter.line_segment([pt(rect, 14.0, 7.7), pt(rect, 18.2, 7.7)], st);
}

/// Broom sweeping icon (Deep cleanup / Top Hero circle).
pub fn draw_broom(painter: &egui::Painter, rect: Rect, color: Color32) {
    let st = stroke(rect, 1.8, color);
    painter.line_segment([pt(rect, 18.6, 4.2), pt(rect, 11.2, 11.6)], st);
    let brush = vec![
        pt(rect, 9.6, 10.2),
        pt(rect, 13.8, 14.4),
        pt(rect, 8.8, 19.8),
        pt(rect, 4.2, 15.2),
    ];
    painter.add(egui::Shape::closed_line(brush, st));
    painter.line_segment([pt(rect, 6.2, 17.2), pt(rect, 8.6, 14.8)], st);
    painter.line_segment([pt(rect, 7.8, 18.6), pt(rect, 10.2, 16.2)], st);
}

/// Rocket icon (PC boost).
pub fn draw_rocket(painter: &egui::Painter, rect: Rect, color: Color32) {
    let st = stroke(rect, 1.75, color);
    let sc = s(rect.width().min(rect.height()));
    let body = vec![
        pt(rect, 19.8, 4.2),
        pt(rect, 18.0, 10.8),
        pt(rect, 12.2, 16.6),
        pt(rect, 7.4, 11.8),
        pt(rect, 13.2, 6.0),
    ];
    painter.add(egui::Shape::closed_line(body, st));
    painter.circle_stroke(pt(rect, 14.2, 9.8), 1.6 * sc, st);
    // Fins
    painter.line_segment([pt(rect, 8.8, 10.4), pt(rect, 5.2, 10.2)], st);
    painter.line_segment([pt(rect, 13.6, 15.2), pt(rect, 13.8, 18.8)], st);
    // Flame
    painter.line_segment([pt(rect, 8.4, 15.6), pt(rect, 4.8, 19.2)], st);
}

/// Speedometer gauge icon (Smart boost).
pub fn draw_gauge(painter: &egui::Painter, rect: Rect, color: Color32) {
    let sc = s(rect.width().min(rect.height()));
    let c = pt(rect, 12.0, 13.0);
    let st = stroke(rect, 1.7, color);
    painter.circle_stroke(c, 8.0 * sc, st);
    painter.line_segment([c, pt(rect, 16.2, 8.8)], st);
    painter.circle_filled(c, 1.4 * sc, color);
}

/// Monitor with ECG pulse line (Health check).
pub fn draw_health(painter: &egui::Painter, rect: Rect, color: Color32) {
    let st = stroke(rect, 1.65, color);
    let mon = Rect::from_two_pos(pt(rect, 3.2, 4.6), pt(rect, 20.8, 16.8));
    painter.rect_stroke(mon, CornerRadius::same(2), st, egui::StrokeKind::Middle);
    painter.line_segment([pt(rect, 12.0, 16.8), pt(rect, 12.0, 19.8)], st);
    painter.line_segment([pt(rect, 8.0, 19.8), pt(rect, 16.0, 19.8)], st);
    let ecg = vec![
        pt(rect, 5.4, 11.2),
        pt(rect, 8.4, 11.2),
        pt(rect, 10.0, 7.6),
        pt(rect, 12.4, 14.0),
        pt(rect, 14.2, 9.8),
        pt(rect, 15.6, 11.2),
        pt(rect, 18.6, 11.2),
    ];
    painter.add(egui::Shape::line(ecg, st));
}

/// Power button icon (Startup).
pub fn draw_power(painter: &egui::Painter, rect: Rect, color: Color32) {
    let sc = s(rect.width().min(rect.height()));
    let c = pt(rect, 12.0, 12.8);
    let r = 7.2 * sc;
    let st = stroke(rect, 1.85, color);
    let mut arc = Vec::new();
    let start = -PI * 0.25;
    let end = PI * 1.25;
    for i in 0..=20 {
        let a = start + (end - start) * (i as f32 / 20.0);
        arc.push(Pos2::new(c.x + a.cos() * r, c.y + a.sin() * r));
    }
    painter.add(egui::Shape::line(arc, st));
    painter.line_segment([pt(rect, 12.0, 3.8), pt(rect, 12.0, 11.8)], st);
}

/// Magnifying glass icon (Scanner).
pub fn draw_scan(painter: &egui::Painter, rect: Rect, color: Color32) {
    let sc = s(rect.width().min(rect.height()));
    let st = stroke(rect, 1.8, color);
    painter.circle_stroke(pt(rect, 10.5, 10.5), 6.0 * sc, st);
    painter.line_segment([pt(rect, 15.0, 15.0), pt(rect, 20.0, 20.0)], stroke(rect, 2.2, color));
}

/// Lock icon (Quarantine Vault).
pub fn draw_lock(painter: &egui::Painter, rect: Rect, color: Color32) {
    let st = stroke(rect, 1.75, color);
    let body = Rect::from_two_pos(pt(rect, 5.2, 10.6), pt(rect, 18.8, 20.2));
    painter.rect_stroke(body, CornerRadius::same(2), st, egui::StrokeKind::Middle);
    let shackle = vec![
        pt(rect, 8.2, 10.6),
        pt(rect, 8.2, 6.8),
        pt(rect, 10.0, 4.4),
        pt(rect, 14.0, 4.4),
        pt(rect, 15.8, 6.8),
        pt(rect, 15.8, 10.6),
    ];
    painter.add(egui::Shape::line(shackle, st));
    painter.circle_filled(pt(rect, 12.0, 15.2), 1.4 * s(rect.width().min(rect.height())), color);
}

/// Vibrant glowing rounded square with 4-point AI sparkles (bottom featured banner).
pub fn draw_sparkle_ai(painter: &egui::Painter, rect: Rect) {
    let sc = s(rect.width().min(rect.height()));
    // Layered blue-green-cyan gradient card feel
    painter.rect_filled(rect, CornerRadius::same((6.0 * sc).max(4.0) as u8), Color32::from_rgb(38, 140, 200));
    let inner = rect.shrink(rect.width() * 0.1);
    painter.rect_filled(inner, CornerRadius::same((5.0 * sc).max(3.0) as u8), Color32::from_rgb(76, 210, 190));
    let center = rect.center();
    let star_r = rect.width() * 0.28;
    let white = Color32::WHITE;
    let star = vec![
        Pos2::new(center.x, center.y - star_r),
        Pos2::new(center.x + star_r * 0.28, center.y - star_r * 0.28),
        Pos2::new(center.x + star_r, center.y),
        Pos2::new(center.x + star_r * 0.28, center.y + star_r * 0.28),
        Pos2::new(center.x, center.y + star_r),
        Pos2::new(center.x - star_r * 0.28, center.y + star_r * 0.28),
        Pos2::new(center.x - star_r, center.y),
        Pos2::new(center.x - star_r * 0.28, center.y - star_r * 0.28),
    ];
    painter.add(egui::Shape::convex_polygon(star, white, Stroke::NONE));
    painter.circle_filled(Pos2::new(rect.right() - 5.0 * sc, rect.top() + 5.5 * sc), 1.8 * sc, Color32::from_rgb(255, 255, 255));
}

/// Decorative mini laptop graphic in top-right of the Home hero card.
pub fn draw_mini_laptop(painter: &egui::Painter, rect: Rect) {
    // Soft glow halo
    painter.circle_filled(
        rect.center() + Vec2::new(8.0, -8.0),
        rect.width() * 0.56,
        Color32::from_rgba_unmultiplied(64, 196, 160, 26),
    );
    painter.circle_filled(
        rect.center() + Vec2::new(-10.0, 2.0),
        rect.width() * 0.36,
        Color32::from_rgba_unmultiplied(107, 213, 255, 22),
    );
    // Screen
    let scr = Rect::from_min_size(rect.min + Vec2::new(14.0, 6.0), Vec2::new(42.0, 26.0));
    painter.rect_filled(scr, CornerRadius::same(3), Color32::from_rgb(138, 152, 174));
    painter.rect_filled(scr.shrink(2.5), CornerRadius::same(2), Color32::from_rgb(66, 128, 196));
    painter.rect_filled(
        Rect::from_min_size(scr.min + Vec2::new(3.0, 3.0), Vec2::new(18.0, 12.0)),
        CornerRadius::same(2),
        Color32::from_rgb(107, 213, 255),
    );
    // Keyboard base
    let base = vec![
        Pos2::new(scr.left() - 2.0, scr.bottom() + 1.0),
        Pos2::new(scr.right() + 2.0, scr.bottom() + 1.0),
        Pos2::new(scr.right() + 7.0, scr.bottom() + 7.0),
        Pos2::new(scr.left() - 7.0, scr.bottom() + 7.0),
    ];
    painter.add(egui::Shape::convex_polygon(base, Color32::from_rgb(160, 174, 194), Stroke::NONE));
    // Small floating leaf accent
    painter.circle_filled(rect.min + Vec2::new(7.0, 12.0), 3.0, Color32::from_rgb(74, 222, 128));
}

/// Circular checkmark status icon.
pub fn draw_check_circle(painter: &egui::Painter, rect: Rect, color: Color32) {
    let sc = s(rect.width().min(rect.height()));
    let st = stroke(rect, 1.9, color);
    painter.circle_stroke(pt(rect, 12.0, 12.0), 8.2 * sc, st);
    painter.line_segment([pt(rect, 8.2, 12.2), pt(rect, 10.8, 14.8)], st);
    painter.line_segment([pt(rect, 10.8, 14.8), pt(rect, 16.0, 9.2)], st);
}

/// Alert warning triangle icon.
pub fn draw_warning_tri(painter: &egui::Painter, rect: Rect, color: Color32) {
    let st = stroke(rect, 1.8, color);
    let tri = vec![pt(rect, 12.0, 3.8), pt(rect, 20.6, 19.2), pt(rect, 3.4, 19.2)];
    painter.add(egui::Shape::closed_line(tri, st));
    painter.line_segment([pt(rect, 12.0, 9.6), pt(rect, 12.0, 14.2)], st);
    painter.circle_filled(pt(rect, 12.0, 16.8), 1.0 * s(rect.width().min(rect.height())), color);
}

/// Helper to reserve space and draw any icon callback neatly inline.
pub fn icon(ui: &mut egui::Ui, size: f32, draw: impl FnOnce(&egui::Painter, Rect)) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    draw(ui.painter(), rect);
}
