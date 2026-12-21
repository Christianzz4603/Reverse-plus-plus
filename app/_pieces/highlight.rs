fn highlight_into(job: &mut egui::text::LayoutJob, line: &str) {
    let (code, comment) = match line.find("//") {
        Some(position) => (&line[..position], Some(&line[position..])),
        None => (line, None),
    };
    let mut word = String::new();
    for character in code.chars() {
        if character.is_alphanumeric() || character == '_' {
            word.push(character);
        } else {
            flush_word(job, &mut word);
            let mut buffer = [0u8; 4];
            append_text(job, character.encode_utf8(&mut buffer), DIM);
        }
    }
    flush_word(job, &mut word);
    if let Some(comment) = comment {
        append_text(job, comment, DIM);
    }
}

/// One pseudocode line with a line-number gutter.
fn highlight_numbered(number: usize, line: &str) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    append_text(&mut job, &format!("{number:>4}  "), DIM.gamma_multiply(0.6));
    highlight_into(&mut job, line);
    job
}

