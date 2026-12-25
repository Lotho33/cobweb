//! Regression: the `MAX_COOKIES` cap must drop the least useful cookies, not
//! simply the ones that were already on disk. A single noisy/hostile response
//! carrying ~200 `Set-Cookie` used to evict the long-lived `cf_clearance` the
//! jar exists to keep, while `note_success` kept the entry looking healthy.
use cobweb::jar::cookie::MAX_COOKIES;
use cobweb::jar::{Cookie, StorageState};

fn cookie(name: &str, expires: f64, domain: &str) -> Cookie {
    let mut c = Cookie::new(name, "v", domain);
    c.expires = expires;
    c
}

#[test]
fn cookie_cap_evicts_the_soonest_to_expire_not_the_oldest_insert() {
    let now = chrono::Utc::now().timestamp() as f64;

    // The clearance earned by an earlier solve: first in, longest lived.
    let mut st = StorageState::default();
    st.cookies
        .push(cookie("cf_clearance", now + 2700.0, ".example.com"));

    // One response worth of junk cookies, all short-lived.
    st.merge_from(
        (0..MAX_COOKIES + 5).map(|i| cookie(&format!("junk{i}"), now + 60.0, ".example.com")),
    );

    assert_eq!(st.cookies.len(), MAX_COOKIES);
    assert!(
        st.cookies.iter().any(|c| c.name == "cf_clearance"),
        "the cap must not evict the long-lived cf_clearance"
    );
    // What survived the cut is the more useful half of the jar.
    assert!(
        st.cookies
            .iter()
            .filter(|c| c.name.starts_with("junk"))
            .all(|c| c.expires <= now + 60.0),
        "the survivors are the expected junk cookies"
    );
    assert!(
        st.cookies
            .iter()
            .filter(|c| c.name.starts_with("junk"))
            .count()
            < MAX_COOKIES
    );
}

#[test]
fn cookie_cap_keeps_session_cookies_over_soon_to_expire_ones() {
    let now = chrono::Utc::now().timestamp() as f64;

    let mut st = StorageState::default();
    // A session cookie (expires < 0): it never dies of old age, so it is not
    // the one to throw away first.
    st.cookies.push(Cookie::new("sess", "v", ".example.com"));
    st.merge_from(
        (0..MAX_COOKIES + 5).map(|i| cookie(&format!("soon{i}"), now + 30.0, ".example.com")),
    );

    assert_eq!(st.cookies.len(), MAX_COOKIES);
    assert!(st.cookies.iter().any(|c| c.name == "sess"));
}
