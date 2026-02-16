use misp_rs::models::event::Event;
use misp_rs::convert::{ToMisp, FromMisp};
use stix_rs::bundle::Bundle;

fn main() {
    let mut event = Event::default();
    event.info = "Threat Intel".to_string();
    
    // Convert MISP event to STIX Bundle
    let bundle = Bundle::from_misp(&event);
    println!("STIX Bundle has {} objects", bundle.objects.len());

    // Convert STIX Bundle back to MISP event
    let result = bundle.to_misp_event();
    if let Some(misp_event) = result.successful.get(0) {
        println!("Converted back to MISP event: {}", misp_event.info);
    }
}
