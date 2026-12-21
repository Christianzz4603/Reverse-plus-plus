    fn functions_page(&mut self, ui: &mut egui::Ui, phone: bool) {
        if self.file.is_none() {
            self.home_page(ui);
            return;
        }
        self.refresh_shown();
        ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text("Search name or address")
                .desired_width(f32::INFINITY),
        );
        ui.horizontal_wrapped(|ui| {
            for (label, value, color) in [
                ("All", FnFilter::All, ACCENT),
                ("Named", FnFilter::Named, BLUE),
                ("JNI", FnFilter::Jni, GOOD),
            ] {
                if toggle_chip(ui, label, self.fn_filter == value, color) {
                    self.fn_filter = value;
                }
            }
            ui.label(
                RichText::new(format!("{} / {}", self.shown.len(), self.functions.len()))
                    .color(DIM)
                    .size(12.0),
            );
        });
        let row_height = 54.0;
        let mut clicked = None;
        let selected = self.selected;
        let functions = &self.functions;
        let shown = &self.shown;
        egui::ScrollArea::vertical()
            .id_salt("function_list")
            .auto_shrink([false, false])
            .show_rows(ui, row_height, shown.len(), |ui, range| {
                for &index in &shown[range] {
                    let row = &functions[index as usize];
                    let (rect, response) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), row_height), egui::Sense::click());
                    let is_selected = selected == Some(row.address);
                    let (fill, stroke) = if is_selected {
                        (ACCENT.gamma_multiply(0.16), Stroke::new(1.5, ACCENT))
                    } else if response.hovered() {
                        (CARD_HOT, Stroke::new(1.0, ACCENT.gamma_multiply(0.5)))
                    } else {
                        (CARD, Stroke::new(1.0, BORDER))
                    };
                    let painter = ui.painter();
                    painter.rect(rect, CornerRadius::same(14), fill, stroke, egui::StrokeKind::Inside);
                    painter.rect_filled(
                        egui::Rect::from_min_size(
                            rect.left_top() + Vec2::new(9.0, 12.0),
                            Vec2::new(4.0, rect.height() - 24.0),
                        ),
                        CornerRadius::same(2),
                        row.kind.color(),
                    );
                    let badge = row.kind.badge();
                    let right_pad = if badge.is_some() { 84.0 } else { 12.0 };
                    let clipped = painter.with_clip_rect(egui::Rect::from_min_max(
                        rect.min,
                        rect.max - Vec2::new(right_pad, 0.0),
                    ));
                    clipped.text(
                        rect.left_top() + Vec2::new(24.0, 9.0),
                        Align2::LEFT_TOP,
                        &row.name,
                        FontId::proportional(15.0),
                        TEXT,
                    );
                    painter.text(
                        rect.left_bottom() + Vec2::new(24.0, -8.0),
                        Align2::LEFT_BOTTOM,
                        format!("{:#010x}", row.address),
                        FontId::monospace(12.0),
                        ACCENT_2,
                    );
                    if let Some(badge) = badge {
                        paint_chip(painter, rect.right_center() - Vec2::new(10.0, 0.0), badge, row.kind.color());
                    }
                    if response.clicked() {
                        clicked = Some(row.address);
                    }
                }
            });
        if let Some(address) = clicked {
            self.select(address, phone);
        }
    }

    fn listing_page(&mut self, ui: &mut egui::Ui) {
        if self.listing.is_empty() {
            empty_state(ui, "Select a function to see its disassembly.");
            return;
        }
        let mut go_patch = false;
        if let Some(address) = self.selected_insn {
            ui.horizontal(|ui| {
                chip(ui, &format!("selected {address:#x}"), WARN);
                if ui.button("Patch here").clicked() {
                    go_patch = true;
                }
            });
        } else {
            ui.label(RichText::new("Tap an instruction to pick a patch address.").color(DIM));
        }
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 8.0;
        let selected_insn = self.selected_insn;
        let mut clicked = None;
        egui::Frame::new()
            .fill(CODE_BG)
            .corner_radius(CornerRadius::same(16))
            .stroke(Stroke::new(1.5, Tab::Listing.color().gamma_multiply(0.6)))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("listing")
                    .auto_shrink([false, false])
                    .show_rows(ui, row_height, self.listing.len(), |ui, range| {
                        for row in &self.listing[range] {
                            let mut job = egui::text::LayoutJob::default();
                            let font = FontId::monospace(13.0);
                            let mut part = |text: String, color: Color32| {
                                job.append(
                                    &text,
                                    0.0,
                                    egui::TextFormat {
                                        font_id: font.clone(),
                                        color,
                                        ..Default::default()
                                    },
                                );
                            };
                            part(format!("{:#010x}  ", row.address), ACCENT_2.gamma_multiply(0.85));
                            part(format!("{:<24} ", row.bytes), DIM.gamma_multiply(0.7));
                            part(format!("{:<7} ", row.mnemonic), row.kind.color());
                            part(row.operands.clone(), TEXT);
                            let selected = selected_insn == Some(row.address);
                            if ui.selectable_label(selected, job).clicked() {
                                clicked = Some(row.address);
                            }
                        }
                    });
            });
        if let Some(address) = clicked {
            self.selected_insn = Some(address);
            self.patch.address = format!("{address:#x}");
            self.status = format!("Patch address {address:#x}");
            self.failed = false;
        }
        if go_patch {
            self.tab = Tab::Patch;
        }
    }

    fn pseudocode_page(&mut self, ui: &mut egui::Ui, phone: bool) {
        if self.pseudocode.is_empty() {
            empty_state(ui, "Select a function to decompile it.");
            return;
        }
        let mut want_xrefs = false;
        let mut copy = false;
        ui.horizontal_wrapped(|ui| {
            if let Some(address) = self.selected {
                chip(ui, &format!("{address:#x}"), ACCENT_2);
            }
            chip(ui, &format!("{} lines", self.pseudocode.len()), DIM);
            if ui.button("Callers / callees").clicked() {
                want_xrefs = true;
            }
            if HAS_CLIPBOARD && ui.button("Copy").clicked() {
                copy = true;
            }
        });
        if copy {
            ui.ctx().copy_text(self.pseudocode.join("\n"));
            self.status = "Copied pseudocode".to_string();
        }
        if want_xrefs && let Some(address) = self.selected {
            self.busy = true;
            let _ = self.requests.send(Request::Xrefs(address));
        }
        let mut jump = None;
        if let Some(xrefs) = &self.xrefs {
            glow_card(ui, ACCENT_2, |ui| {
                for (title, list) in [("Called by", &xrefs.callers), ("Calls", &xrefs.callees)] {
                    ui.label(RichText::new(format!("{title} ({})", list.len())).strong().size(14.0));
                    ui.horizontal_wrapped(|ui| {
                        for (address, name) in list.iter().take(24) {
                            let button = egui::Button::new(RichText::new(clip_text(name.clone(), 26)).size(12.5))
                                .corner_radius(CornerRadius::same(255));
                            if ui.add(button).clicked() {
                                jump = Some(*address);
                            }
                        }
                        if list.len() > 24 {
                            ui.label(RichText::new(format!("+{} more", list.len() - 24)).color(DIM).size(12.0));
                        }
                    });
                }
            });
        }
        egui::Frame::new()
            .fill(CODE_BG)
            .corner_radius(CornerRadius::same(16))
            .stroke(Stroke::new(1.5, Tab::Pseudocode.color().gamma_multiply(0.6)))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 3.0;
                let lines = &self.pseudocode;
                egui::ScrollArea::both()
                    .id_salt("pseudocode")
                    .auto_shrink([false, false])
                    .show_rows(ui, row_height, lines.len(), |ui, range| {
                        for (offset, line) in lines[range.clone()].iter().enumerate() {
                            ui.label(highlight_numbered(range.start + offset + 1, line));
                        }
                    });
            });
        if let Some(address) = jump {
            self.select(address, phone);
        }
    }

    fn graph_page(&mut self, ui: &mut egui::Ui) {
        // Pinch to zoom on touch screens, ctrl+scroll on desktop.
        let pinch = ui.input(|input| input.zoom_delta());
        if (pinch - 1.0).abs() > f32::EPSILON {
            self.graph_zoom = (self.graph_zoom * pinch).clamp(0.25, 2.5);
        }
        let Some(graph) = &self.graph else {
            empty_state(ui, "Select a function to see its control-flow graph.");
            return;
        };
        ui.horizontal_wrapped(|ui| {
            chip(ui, &format!("{} blocks", graph.data.blocks.len()), PINK);
            chip(ui, &format!("{} edges", graph.data.edges.len()), DIM);
            chip(ui, "taken", GOOD);
            chip(ui, "not taken", BAD);
            chip(ui, "jump", BLUE);
        });
        ui.add(egui::Slider::new(&mut self.graph_zoom, 0.25..=2.5).text("zoom"));
        egui::Frame::new()
            .fill(CODE_BG)
            .corner_radius(CornerRadius::same(16))
            .stroke(Stroke::new(1.5, Tab::Graph.color().gamma_multiply(0.6)))
            .inner_margin(Margin::same(6))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("graph")
                    .auto_shrink([false, false])
                    .show(ui, |ui| graph.draw(ui, self.graph_zoom));
            });
    }

    fn strings_page(&mut self, ui: &mut egui::Ui) {
        if !self.strings_requested {
            self.strings_requested = true;
            self.busy = true;
            let _ = self.requests.send(Request::Strings);
        }
        ui.add(
            egui::TextEdit::singleline(&mut self.strings_filter)
                .hint_text("Search strings: premium, license, isPro, http ...")
                .desired_width(f32::INFINITY),
        );
        let key = (self.strings_filter.trim().to_ascii_lowercase(), self.strings.len());
        if self.strings_key.as_ref() != Some(&key) {
            self.strings_shown.clear();
            for (index, row) in self.strings.iter().enumerate() {
                if key.0.is_empty() || contains_ci(&row.value, &key.0) {
                    self.strings_shown.push(index as u32);
                }
            }
            self.strings_key = Some(key);
        }
        ui.label(
            RichText::new(format!(
                "{} of {} strings. Tap one to use its address for patching.",
                self.strings_shown.len(),
                self.strings.len()
            ))
            .color(DIM)
            .size(12.5),
        );
        let row_height = 48.0;
        let mut clicked = None;
        let strings = &self.strings;
        let shown = &self.strings_shown;
        egui::ScrollArea::vertical()
            .id_salt("strings")
            .auto_shrink([false, false])
            .show_rows(ui, row_height, shown.len(), |ui, range| {
                for &index in &shown[range] {
                    let row = &strings[index as usize];
                    let (rect, response) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), row_height), egui::Sense::click());
                    let (fill, stroke) = if response.hovered() {
                        (CARD_HOT, Stroke::new(1.0, GOOD.gamma_multiply(0.6)))
                    } else {
                        (CARD, Stroke::new(1.0, BORDER))
                    };
                    let painter = ui.painter();
                    painter.rect(rect, CornerRadius::same(14), fill, stroke, egui::StrokeKind::Inside);
                    let clipped = painter.with_clip_rect(rect.shrink2(Vec2::new(12.0, 0.0)));
                    clipped.text(
                        rect.left_top() + Vec2::new(14.0, 8.0),
                        Align2::LEFT_TOP,
                        row.value.replace('\n', " "),
                        FontId::monospace(13.0),
                        TEXT,
                    );
                    painter.text(
                        rect.left_bottom() + Vec2::new(14.0, -7.0),
                        Align2::LEFT_BOTTOM,
                        format!("{:#010x}", row.address),
                        FontId::monospace(11.5),
                        GOOD,
                    );
                    if response.clicked() {
                        clicked = Some(index as usize);
                    }
                }
            });
        if let Some(index) = clicked {
            let address = strings[index].address;
            let value = strings[index].value.clone();
            self.patch.address = format!("{address:#x}");
            self.status = format!("Patch address {address:#x}");
            self.failed = false;
            if HAS_CLIPBOARD {
                ui.ctx().copy_text(value);
            }
        }
    }

    fn patch_page(&mut self, ui: &mut egui::Ui) {
        if !self.patch.can_patch {
            glow_card(ui, WARN, |ui| {
                ui.label(RichText::new("Patching").strong().size(18.0));
                ui.label(RichText::new("Open an ELF (.so), PE or Mach-O file to patch it.").color(DIM));
                ui.label(
                    RichText::new("For an APK, tap it in the file list and extract its native library first.")
                        .color(DIM),
                );
            });
            return;
        }
        let address = parse_number(&self.patch.address);
        let requests = self.requests.clone();
        let send = move |op: PatchOp| {
            let _ = requests.send(Request::Patch(op));
        };
        let mut open_patched = false;
        egui::ScrollArea::vertical()
            .id_salt("patch_page")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                glow_card(ui, WARN, |ui| {
                    ui.label(RichText::new("Quick mods").strong().size(18.0));
                    ui.label(
                        RichText::new(
                            "Pick an address (tap a function, or an instruction in Listing), then apply a patch. \
                             The patch is written for the file's own CPU. Patches are applied to a copy in memory; \
                             nothing changes on disk until you save.",
                        )
                        .color(DIM)
                        .size(12.5),
                    );
                    ui.horizontal(|ui| {
                        ui.label("Address");
                        ui.add(egui::TextEdit::singleline(&mut self.patch.address).desired_width(160.0));
                        if address.is_none() && !self.patch.address.trim().is_empty() {
                            ui.label(RichText::new("not a hex address").color(BAD).size(12.0));
                        }
                    });
                    ui.columns(2, |columns| {
                        if big_button(&mut columns[0], "Return true", GOOD)
                            && let Some(address) = address
                        {
                            send(PatchOp::ReturnConst { address, value: 1 });
                        }
                        if big_button(&mut columns[1], "Return false", BAD)
                            && let Some(address) = address
                        {
                            send(PatchOp::ReturnConst { address, value: 0 });
                        }
                    });
                    ui.columns(2, |columns| {
                        if big_button(&mut columns[0], "NOP", DIM)
                            && let (Some(address), Ok(length)) = (address, self.patch.length.trim().parse::<usize>())
                        {
                            send(PatchOp::Nop { address, length });
                        }
                        if big_button(&mut columns[1], "Invert branch", BLUE)
                            && let Some(address) = address
                        {
                            send(PatchOp::InvertBranch { address });
                        }
                    });
                    egui::CollapsingHeader::new("Advanced").show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("NOP bytes");
                            ui.add(egui::TextEdit::singleline(&mut self.patch.length).desired_width(60.0));
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Return value (hex)");
                            ui.add(egui::TextEdit::singleline(&mut self.patch.value).desired_width(90.0));
                            if ui.button("Return constant").clicked()
                                && let (Some(address), Some(value)) = (address, parse_number(&self.patch.value))
                            {
                                send(PatchOp::ReturnConst {
                                    address,
                                    value: value as u32,
                                });
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Bytes");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.patch.bytes)
                                    .hint_text("90 90 c3")
                                    .desired_width(220.0),
                            );
                            if ui.button("Write").clicked()
                                && let (Some(address), Some(data)) = (address, parse_bytes(&self.patch.bytes))
                            {
                                send(PatchOp::Bytes { address, data });
                            }
                        });
                    });
                    ui.horizontal(|ui| {
                        if ui.button("Undo").clicked() {
                            send(PatchOp::Undo);
                        }
                        if ui.button("Revert all").clicked() {
                            send(PatchOp::RevertAll);
                        }
                    });
                });
                glow_card(ui, ACCENT, |ui| {
                    ui.label(RichText::new("Save").strong().size(16.0));
                    ui.add(egui::TextEdit::singleline(&mut self.patch.save_path).desired_width(f32::INFINITY));
                    ui.horizontal(|ui| {
                        if ui.add(primary_button("Save patched file", ACCENT)).clicked()
                            && !self.patch.save_path.trim().is_empty()
                        {
                            send(PatchOp::Save(PathBuf::from(self.patch.save_path.trim())));
                        }
                        if self.patch.saved.is_some() && ui.button("Open patched file").clicked() {
                            open_patched = true;
                        }
                    });
                });
                glow_card(ui, BORDER, |ui| {
                    ui.label(RichText::new("Patch journal").strong().size(16.0));
                    egui::ScrollArea::vertical().id_salt("patch_log").max_height(220.0).show(ui, |ui| {
                        let text = if self.patch.log.is_empty() {
                            "No patches yet."
                        } else {
                            &self.patch.log
                        };
                        ui.label(RichText::new(text).monospace());
                    });
                });
            });
        if open_patched && let Some(path) = self.patch.saved.clone() {
            self.open(path);
        }
    }

    fn page(&mut self, ui: &mut egui::Ui, phone: bool) {
        if self.file.is_none() {
            self.home_page(ui);
            return;
        }
        match self.tab {
            Tab::Functions => self.functions_page(ui, phone),
            Tab::Listing => self.listing_page(ui),
            Tab::Pseudocode => self.pseudocode_page(ui, phone),
            Tab::Graph => self.graph_page(ui),
            Tab::Strings => self.strings_page(ui),
            Tab::Patch => self.patch_page(ui),
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let phone = ctx.screen_rect().width() < PHONE_WIDTH;
        if self.themed != Some(phone) {
            apply_theme(ctx, phone);
            self.themed = Some(phone);
        }
        self.poll();
        let dropped = ctx.input(|input| input.raw.dropped_files.iter().find_map(|file| file.path.clone()));
        if let Some(path) = dropped {
            self.open_any(path);
        }
        let plain = |fill: Color32| egui::Frame::new().fill(fill).inner_margin(Margin::symmetric(14, 10));
        let bordered = |fill: Color32| plain(fill).stroke(Stroke::new(1.0, BORDER));

        egui::TopBottomPanel::top("app_bar")
            .frame(bordered(SURFACE))
            .show(ctx, |ui| self.app_bar(ui));

        if phone {
            if self.file.is_some() {
                egui::TopBottomPanel::bottom("nav")
                    .frame(
                        egui::Frame::new()
                            .fill(SURFACE)
                            .stroke(Stroke::new(1.0, BORDER))
                            .corner_radius(CornerRadius {
                                nw: 22,
                                ne: 22,
                                sw: 0,
                                se: 0,
                            })
                            .inner_margin(Margin::symmetric(8, 8)),
                    )
                    .show(ctx, |ui| {
                        ui.columns(PHONE_TABS.len(), |columns| {
                            for (column, tab) in columns.iter_mut().zip(PHONE_TABS) {
                                if nav_item(column, tab, self.tab, tab.short(), 44.0) {
                                    self.tab = tab;
                                }
                            }
                        });
                    });
            }
            egui::TopBottomPanel::bottom("status")
                .frame(plain(BG))
                .show(ctx, |ui| self.status_bar(ui));
            egui::CentralPanel::default()
                .frame(plain(BG))
                .show(ctx, |ui| self.page(ui, true));
        } else {
            egui::TopBottomPanel::bottom("status")
                .frame(bordered(SURFACE))
                .show(ctx, |ui| self.status_bar(ui));
            if self.file.is_some() {
                egui::SidePanel::left("functions")
                    .default_width(380.0)
                    .frame(plain(BG))
                    .show(ctx, |ui| self.functions_page(ui, false));
            }
            egui::CentralPanel::default().frame(plain(BG)).show(ctx, |ui| {
                if self.file.is_some() {
                    ui.horizontal(|ui| {
                        for tab in WIDE_TABS {
                            let clicked = ui
                                .allocate_ui(Vec2::new(118.0, 38.0), |ui| nav_item(ui, tab, self.tab, tab.title(), 38.0))
                                .inner;
                            if clicked {
                                self.tab = tab;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    if self.tab == Tab::Functions {
                        self.tab = Tab::Pseudocode;
                    }
                }
                self.page(ui, false);
            });
        }
    }
}

/// Desktop entry point (Linux and Windows; macOS and iOS are not supported targets).
pub fn run_desktop() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Reverse++")
            .with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Reverse++",
        options,
        Box::new(|creation| Ok(Box::new(App::new(creation.egui_ctx.clone())))),
    )
}

/// Android entry point. The Android activity calls this instead of `main`; the whole UI is the
/// same code as on the desktop, switching to the phone layout on narrow screens.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag("ReversePP"),
    );
    std::panic::set_hook(Box::new(|info| {
        log::error!("panic: {info}\n{}", std::backtrace::Backtrace::force_capture());
    }));
    log::info!("Reverse++ starting");

    let options = eframe::NativeOptions {
        android_app: Some(app),
        ..Default::default()
    };
    if let Err(error) = eframe::run_native(
        "Reverse++",
        options,
        Box::new(|creation| Ok(Box::new(App::new(creation.egui_ctx.clone())))),
    ) {
        log::error!("eframe stopped: {error}");
    }
}
