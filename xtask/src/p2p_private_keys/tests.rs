use super::{format_key, parse_by_document_order};

#[test]
fn random_lists() {
    for _ in 0..2000 {
        let mut keys = Vec::new();
        let mut document = String::new();
        let mut is_valid = true;
        for _ in 0..rand::random_range(0..10) {
            let key = rand::random::<[u8; 32]>();
            let line = format_key(&key);
            match rand::random_range(0..40) {
                0..20 => {
                    keys.push(key);
                    document.push_str(&line);
                }
                20..25 => {
                    keys.push(key);
                    document.push_str(&format!("  {line}\t\r"));
                }
                25..30 => document.push_str(&format!("# {line}")),
                30..36 => {}
                invalid => {
                    is_valid = false;
                    document.push_str(&match invalid {
                        36 => format!("{line}0"),
                        37 => String::from(&line[1..]),
                        38 => format!("{}é", &line[2..]),
                        _ => format!("{}G", &line[1..]),
                    });
                }
            }
            document.push('\n');
        }
        if rand::random() {
            document.pop();
        }

        let result = parse_by_document_order(&document);
        assert_eq!(result.ok(), is_valid.then_some(keys), "{document:?}");
    }
}
