//! Calendar reminders for renewing a certificate

use crate::brand;
use crate::models::CertificateInfo;
use chrono::{Duration, NaiveDate, Utc};
use icalendar::{Alarm, Calendar, Component, Event, EventLike, Trigger};

/// All-day reminders: when renewal should have happened, a week before, the day
/// before, and on the day. Reminders in the past are left out, as are ones from
/// before the certificate existed.
pub fn reminders(target: &str, cert: &CertificateInfo) -> String {
    let expires = cert.not_after.date_naive();
    let mut calendar = Calendar::empty();
    calendar
        .append_property(("VERSION", "2.0"))
        .append_property((
            "PRODID",
            format!("-//{0}//{0} {1}//EN", brand::NAME, brand::VERSION).as_str(),
        ))
        .append_property(("CALSCALE", "GREGORIAN"))
        .name(&format!("{target} certificate"))
        // Calendar apps that support it use the brand's colour.
        .append_property(("COLOR", "royalblue"))
        .append_property(("X-APPLE-CALENDAR-COLOR", "#2F55F0"));

    let window = cert.renewal_window_days();
    let mut days: Vec<i64> = [window, 7, 1, 0]
        .into_iter()
        .filter(|d| *d <= window)
        .collect();
    days.dedup();
    for before in days {
        let date = expires - Duration::days(before);
        if date < Utc::now().date_naive() && before > 0 {
            continue;
        }
        let title = match before {
            0 => format!("{target}: TLS certificate expires today"),
            1 => format!("{target}: TLS certificate expires tomorrow"),
            d if d == window => format!("{target}: check the TLS certificate has renewed"),
            d => format!("{target}: TLS certificate expires in {d} days"),
        };
        calendar.push(event(target, cert, date, before, &title));
    }
    calendar.to_string()
}

fn event(target: &str, cert: &CertificateInfo, date: NaiveDate, before: i64, title: &str) -> Event {
    let print: String = cert
        .thumbprint
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(16)
        .collect();
    let text = format!(
        "The certificate for {} was issued by {} and expires on {}.\n\n\
         To check it: ssl-toolkit-cli -d {target}\n\n{}",
        cert.subject_cn(),
        cert.issuer_cn(),
        cert.not_after.format("%-d %B %Y at %H:%M UTC"),
        brand::byline(),
    );
    let id = format!("{print}-{before}@ssl-toolkit.dev");
    let mut alarm = Alarm::display(title, Trigger::before_start(Duration::hours(-9)));
    alarm.uid(&format!("alarm-{id}"));
    Event::new()
        // The same certificate gives the same IDs, so importing twice does not
        // make a second set.
        .uid(&id)
        .summary(title)
        .description(&text)
        .starts(date)
        .ends(date + Duration::days(1))
        .alarm(alarm)
        .done()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert_ops::create::{Order, self_signed};
    use crate::checks::CertificateChecker;

    fn lasting(days: u32) -> CertificateInfo {
        let order = Order {
            names: vec!["example.com".into()],
            ..Default::default()
        };
        let pem = ::pem::parse(self_signed(&order, days).unwrap().document).unwrap();
        CertificateChecker::new()
            .parse_certificate(pem.contents())
            .unwrap()
    }

    #[test]
    fn ninety_day_certificates_get_four_reminders() {
        let cert = lasting(90);
        let text = reminders("example.com", &cert);
        assert!(text.starts_with("BEGIN:VCALENDAR") && text.trim_end().ends_with("END:VCALENDAR"));
        assert_eq!(text.matches("BEGIN:VEVENT").count(), 4);
        assert_eq!(text.matches("PRODID").count(), 1);
        assert!(text.contains("ssl-toolkit"));
        let ids = |t: &str| {
            t.lines()
                .filter(|l| l.starts_with("UID"))
                .map(String::from)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&text), ids(&reminders("example.com", &cert)));
    }

    #[test]
    fn short_certificates_are_not_nagged_about_from_day_one() {
        // Six days: a two-day window, then the day before, then the day itself.
        assert_eq!(
            reminders("a", &lasting(6)).matches("BEGIN:VEVENT").count(),
            3
        );
    }
}
