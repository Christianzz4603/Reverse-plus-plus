    fn draw(&self, ui: &mut egui::Ui, zoom: f32) {
        let margin = 20.0;
        // Only what is on screen gets painted: a big function has hundreds of blocks and drawing
        // all of them every frame is what makes graph views stutter on phones.
        let visible = ui.clip_rect();
        let (response, painter) =
            ui.allocate_painter(self.size * zoom + Vec2::splat(margin * 2.0), egui::Sense::hover());
        let origin = response.rect.min + Vec2::splat(margin);
        let place = |rect: egui::Rect| {
            egui::Rect::from_min_max(
                origin + rect.min.to_vec2() * zoom,
                origin + rect.max.to_vec2() * zoom,
            )
        };
        let mut has_exit_edge = vec![false; self.data.blocks.len()];
        for &(from, to, kind) in &self.data.edges {
            has_exit_edge[from] = true;
            let color = match kind {
                EdgeKind::Taken => GOOD,
                EdgeKind::NotTaken => BAD,
                EdgeKind::Jump => BLUE,
                EdgeKind::Fall => DIM,
            };
            let a = place(self.rects[from]);
            let b = place(self.rects[to]);
            let start = egui::pos2(a.center().x, a.bottom());
            let end = egui::pos2(b.center().x, b.top());
            if !egui::Rect::from_two_pos(start, end).expand(40.0).intersects(visible) {
                continue;
            }
            let bend = ((end.y - start.y).abs() * 0.5).max(28.0 * zoom);
            let control_1 = egui::pos2(start.x, start.y + bend);
            let control_2 = egui::pos2(end.x, end.y - bend);
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                [start, control_1, control_2, end],
                false,
                Color32::TRANSPARENT,
                Stroke::new(2.0, color),
            ));
            let direction = (end - control_2).normalized();
            if direction.x.is_finite() && direction.y.is_finite() {
                let normal = Vec2::new(-direction.y, direction.x);
                let scale = zoom.max(0.6);
                let base = end - direction * 10.0 * scale;
                painter.add(egui::Shape::convex_polygon(
                    vec![end, base + normal * 5.0 * scale, base - normal * 5.0 * scale],
                    color,
                    Stroke::NONE,
                ));
            }
        }
        for (index, block) in self.data.blocks.iter().enumerate() {
            let rect = place(self.rects[index]);
            if !rect.intersects(visible) {
                continue;
            }
            // Green outline: function entry. Red: leaves the function (no outgoing edge).
            let outline = if index == 0 {
                GOOD
            } else if !has_exit_edge[index] {
                BAD
            } else {
                ACCENT
            };
            painter.rect(
                rect,
                CornerRadius::same(12),
                CARD,
                Stroke::new(1.5, outline.gamma_multiply(0.9)),
                egui::StrokeKind::Inside,
            );
            let header = egui::Rect::from_min_size(rect.min, Vec2::new(rect.width(), 22.0 * zoom));
            painter.rect_filled(
                header.shrink(1.5),
                CornerRadius {
                    nw: 10,
                    ne: 10,
                    sw: 0,
                    se: 0,
                },
                outline.gamma_multiply(0.28),
            );
            painter.text(
                header.left_center() + Vec2::new(10.0 * zoom, 0.0),
                Align2::LEFT_CENTER,
                format!("{:#x}", block.start),
                FontId::monospace(12.0 * zoom),
                TEXT,
            );
            for (line_index, line) in block.lines.iter().enumerate() {
                painter.text(
                    egui::pos2(
                        rect.left() + 10.0 * zoom,
                        rect.top() + (24.0 + LINE_HEIGHT * line_index as f32) * zoom,
                    ),
                    Align2::LEFT_TOP,
                    line,
                    FontId::monospace(11.5 * zoom),
                    TEXT,
                );
            }
        }
    }
}

