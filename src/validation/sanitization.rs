pub fn sanitize_html(input: &str) -> String {
    // Simple HTML strip
    let mut result = String::new();
    let mut in_tag = false;
    for c in input.chars() {
        if c == '<' {
            in_tag = true;
        } else if c == '>' {
            in_tag = false;
        } else if !in_tag {
            result.push(c);
        }
    }
    result
}

pub fn sanitize_sql(input: &str) -> String {
    // Basic SQL injection prevention by escaping single quotes
    input.replace("'", "''")
}

pub fn sanitize_xss(input: &str) -> String {
    // Basic XSS prevention by escaping special characters
    input.replace("&", "&amp;")
         .replace("<", "&lt;")
         .replace(">", "&gt;")
         .replace("\"", "&quot;")
         .replace("'", "&#x27;")
}

pub fn sanitize_path(input: &str) -> String {
    // Basic path traversal prevention by removing ".."
    input.replace("..", "")
}
