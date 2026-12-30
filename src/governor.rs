//! Model-pressure governor: a per-model concurrency gate beside the rate limiter.
//!
//! Providers cap how many requests may be *in flight* on a model at once, which
//! is a different resource from the per-key request rate and is shared across
//! every key. Failing over to another key cannot relieve it, so the usual
//! response to a rebuff — bench the lane, try the next one — burns healthy key
//! capacity on an attempt that was never going to work.
//!
//! Detection is behavioral rather than a string match on the provider's error.
//! Per-key rate limiters are independent, and the pool already paces each key
//! under its own budget, so rebuffs on one key say nothing about another. When
//! the *same model* is rebuffed on two different keys within seconds, that
//! correlation is the evidence: the constraint is model-scoped. This needs no
//! knowledge of the provider's error wording, so it keeps working when that
//! wording changes and works across providers that phrase it differently.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Rebuffs older than this are no longer evidence of anything current.
const EVIDENCE_WINDOW: Duration = Duration::from_secs(10);

/// Distinct keys that must be rebuffed on one model before we hold the model
/// responsible. Two suffices: independent limiters do not correlate by chance.
const KEYS_TO_INDICT: usize = 2;

/// A governed model with no rebuff for this long returns to ungoverned. The
/// provider's worker pool is shared infrastructure, so the real ceiling moves
/// with other tenants' load and a cap we picked minutes ago is stale.
const DISSOLVE_AFTER: Duration = Duration::from_secs(10 * 60);

/// Minimum gap between two cuts. One episode of pressure produces a burst of
/// rebuffs — every request already in flight fails at once — and halving on each
/// of them ratchets the cap toward 1 in seconds. Each cut lowers concurrency,
/// which lowers the observed in-flight count, which makes the next cut smaller
/// still: a spiral that ends with the model throttled far below what the
/// provider would actually allow. One episode, one cut.
const ADJUST_COOLDOWN: Duration = Duration::from_secs(5);

/// Never cap a model below this. One permit serializes every caller behind a
/// single request, which on a slow model is indistinguishable from an outage —
/// and a provider that cannot serve two at once has a problem no gate fixes.
const MIN_LIMIT: usize = 2;

/// Beyond this many distinct tracked models, new client-supplied model names
/// are ignored rather than given an entry, mirroring how metrics caps its
/// series at `MAX_SERIES`. Model names arrive in request bodies, so a map
/// keyed on one grows as far as a caller cares to push it; without this cap,
/// `admit` and `note_rebuff` hand an attacker unbounded memory growth.
const MAX_MODEL_ENTRIES: usize = 500;

/// Additive increase: a model with no rebuff for this long gets one more permit.
/// Cutting hard and climbing back slowly is what stops a transient blip from
/// parking a model at a cap it no longer needs.
///
/// Growth is evaluated lazily, when a request asks for a permit, so this is one
/// permit per minute *of traffic* rather than of wall clock. Under load that is
/// the same thing; on an idle model nothing grows, which costs nothing because
/// an idle model is not waiting on the cap, and a long enough silence dissolves
/// it outright. Measured live: a model cut to 20 sat at 20 while it drained,
/// then rose to 21.
const GROW_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
struct ModelState {
    /// Adaptive concurrency cap; 0 means ungoverned.
    limit: usize,
    /// Configured static cap from `settings.model_max_inflight`; 0 means none.
    /// Acts as a ceiling: the adaptive governor can never gate a model above it,
    /// and 0 leaves the adaptive behavior exactly as it was.
    static_cap: usize,
    /// Permits currently held — requests in flight upstream on this model.
    inflight: usize,
    /// Recent rebuffs as (when, which lane), pruned to `EVIDENCE_WINDOW`.
    rebuffs: Vec<(Instant, usize)>,
    last_rebuff: Option<Instant>,
    /// When the cap last moved, in either direction. Paces both cuts and growth.
    last_adjusted: Option<Instant>,
}

impl ModelState {
    /// The cap actually enforced: without a static cap the adaptive limit as
    /// before; with one, the configured cap while the adaptive governor is
    /// ungoverned and the smaller of the two once it is engaged. 0 means
    /// ungoverned.
    fn effective_limit(&self) -> usize {
        if self.static_cap == 0 {
            self.limit
        } else if self.limit == 0 {
            self.static_cap
        } else {
            self.limit.min(self.static_cap)
        }
    }

    fn prune(&mut self, now: Instant) {
        self.rebuffs
            .retain(|(at, _)| now.duration_since(*at) < EVIDENCE_WINDOW);
    }

    /// How many distinct keys have been rebuffed inside the evidence window.
    fn implicated_keys(&self) -> usize {
        let mut lanes: Vec<usize> = self.rebuffs.iter().map(|(_, lane)| *lane).collect();
        lanes.sort_unstable();
        lanes.dedup();
        lanes.len()
    }
}

/// A model under a concurrency cap, as reported to operators.
#[derive(serde::Serialize, Debug, PartialEq)]
pub struct ModelPressure {
    pub model: String,
    pub limit: usize,
    pub inflight: usize,
}

#[derive(Default)]
pub struct Governor {
    models: Mutex<HashMap<String, ModelState>>,
}

impl Governor {
    /// Record that `model` was rebuffed while being served by `lane`.
    ///
    /// Once two distinct keys are implicated the model is governed, starting at
    /// half the concurrency we were actually running. Halving is deliberate: the
    /// true ceiling is unknown and shared with other tenants, so the useful move
    /// is to back off decisively and climb back, not to guess a number.
    pub fn note_rebuff(&self, model: &str, lane: usize, now: Instant) {
        let mut models = self.models.lock().unwrap();
        let state = match models.get_mut(model) {
            Some(state) => state,
            None => {
                // The map is full and this model has never been tracked: ignore
                // the rebuff rather than grow the map on client-supplied input.
                if models.len() >= MAX_MODEL_ENTRIES {
                    return;
                }
                models.entry(model.to_string()).or_default()
            }
        };
        state.prune(now);
        state.rebuffs.push((now, lane));
        state.last_rebuff = Some(now);

        // One episode of pressure fails every in-flight request at once. Cutting
        // on each of those rebuffs would ratchet the cap toward 1 within seconds.
        let just_adjusted = state
            .last_adjusted
            .is_some_and(|at| now.duration_since(at) < ADJUST_COOLDOWN);

        // A rebuff that lands while we are already under our own cap says nothing
        // about the cap. Our gate was not the constraint, so the pressure came
        // from elsewhere on a pool we share — and cutting for that lets one busy
        // neighbour ratchet us to a standstill. Measured: without this the cap
        // walked 75 -> 3 -> 1 over five minutes while throughput decayed with it.
        let our_gate_was_binding = state.limit == 0 || state.inflight >= state.limit;

        if state.implicated_keys() >= KEYS_TO_INDICT && !just_adjusted && our_gate_was_binding {
            let observed = state.inflight.max(1);
            let backed_off = (observed / 2).max(MIN_LIMIT);
            let was = state.limit;
            state.limit = if state.limit == 0 {
                backed_off
            } else {
                state.limit.min(backed_off)
            };
            if state.limit != was {
                state.last_adjusted = Some(now);
                // The one moment worth announcing: from here requests wait on a
                // gate that consumes no rate budget, so every rate figure will
                // read low while the proxy is in fact working as hard as allowed.
                println!(
                    "  governing {model} at {} concurrent ({} keys rebuffed, {} in flight)",
                    state.limit,
                    state.implicated_keys(),
                    observed
                );
            }
        }
    }

    /// Replace the configured static per-model caps.
    ///
    /// A settings save carries the whole map, so a model absent from the new map
    /// loses its static cap rather than silently keeping an old one. Models the
    /// map names get an entry even before any traffic, because `/api/pressure`
    /// reports every statically capped model whether or not the adaptive
    /// governor has indicted it.
    pub fn set_static_caps(&self, caps: &HashMap<String, usize>) {
        let mut models = self.models.lock().unwrap();
        for (model, state) in models.iter_mut() {
            state.static_cap = caps.get(model).copied().unwrap_or(0);
        }
        for (model, cap) in caps {
            if *cap > 0 {
                models.entry(model.clone()).or_default().static_cap = *cap;
            }
        }
    }

    /// Current concurrency cap for `model`; 0 means ungoverned. A model that has
    /// been quiet for `DISSOLVE_AFTER` releases its adaptive cap here. A static
    /// cap from settings is a ceiling: it is the whole cap while the adaptive
    /// governor is ungoverned, and once adaptive pressure engages the result is
    /// the smaller of the two, so growth never climbs past it. With no static
    /// cap configured the adaptive behavior is unchanged.
    pub fn limit(&self, model: &str, now: Instant) -> usize {
        let mut models = self.models.lock().unwrap();
        let Some(state) = models.get_mut(model) else {
            return 0;
        };
        if state
            .last_rebuff
            .is_some_and(|at| now.duration_since(at) >= DISSOLVE_AFTER)
        {
            state.limit = 0;
            state.rebuffs.clear();
            state.last_rebuff = None;
            state.last_adjusted = None;
        } else if state.limit > 0 {
            // Additive increase. Without a way back up, one bad moment parks the
            // model at a reduced cap until it dissolves entirely — throttling it
            // for minutes on evidence that is seconds old.
            let since = state.last_adjusted.or(state.last_rebuff);
            if since.is_some_and(|at| now.duration_since(at) >= GROW_INTERVAL) {
                state.limit += 1;
                state.last_adjusted = Some(now);
            }
        }
        state.effective_limit()
    }

    /// Every model currently under a cap, with its cap and live concurrency.
    ///
    /// This includes every model with a configured static cap, whether or not
    /// the adaptive governor ever indicted it: an operator who set a cap needs
    /// to see the gate it creates even while it is idle.
    ///
    /// This is the operator-facing answer to "why is it slow when the keys look
    /// idle". A request gated here never reaches the rate limiter, so rate-based
    /// capacity reads 0% while everything stalls; without this the blocking
    /// constraint is invisible.
    pub fn pressured(&self, now: Instant) -> Vec<ModelPressure> {
        let mut models = self.models.lock().unwrap();
        let mut out: Vec<ModelPressure> = models
            .iter_mut()
            .filter_map(|(model, state)| {
                if state
                    .last_rebuff
                    .is_some_and(|at| now.duration_since(at) >= DISSOLVE_AFTER)
                {
                    state.limit = 0;
                    state.rebuffs.clear();
                    state.last_rebuff = None;
                }
                let limit = state.effective_limit();
                (limit > 0).then(|| ModelPressure {
                    model: model.clone(),
                    limit,
                    inflight: state.inflight,
                })
            })
            .collect();
        out.sort_by(|a, b| a.model.cmp(&b.model));
        out
    }

    /// Requests in flight on `model` right now.
    pub fn inflight(&self, model: &str) -> usize {
        self.models
            .lock()
            .unwrap()
            .get(model)
            .map_or(0, |s| s.inflight)
    }
}

/// Claim a concurrency slot on `model`, or `None` when it is at its cap.
/// Ungoverned models always admit. The permit releases on drop.
pub fn admit(gov: &Arc<Governor>, model: &str, now: Instant) -> Option<ModelPermit> {
    let limit = gov.limit(model, now);
    let mut models = gov.models.lock().unwrap();
    let state = match models.get_mut(model) {
        Some(state) => state,
        None => {
            // The map is full and this model has never been tracked: it is
            // ungoverned (`limit` above returned 0), so admit it without an
            // entry rather than grow the map on client-supplied input. The
            // permit's drop finds no entry and is a no-op, so nothing leaks
            // either way.
            if models.len() >= MAX_MODEL_ENTRIES {
                return Some(ModelPermit {
                    governor: gov.clone(),
                    model: model.to_string(),
                });
            }
            models.entry(model.to_string()).or_default()
        }
    };
    if limit > 0 && state.inflight >= limit {
        return None;
    }
    state.inflight += 1;
    Some(ModelPermit {
        governor: gov.clone(),
        model: model.to_string(),
    })
}

/// Holds one model-concurrency slot, releasing it on drop so a request frees it
/// however it ends.
pub struct ModelPermit {
    governor: Arc<Governor>,
    model: String,
}

impl Drop for ModelPermit {
    fn drop(&mut self) {
        if let Some(state) = self.governor.models.lock().unwrap().get_mut(&self.model) {
            state.inflight = state.inflight.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn governor() -> Arc<Governor> {
        Arc::new(Governor::default())
    }

    #[test]
    fn a_model_starts_ungoverned() {
        let g = governor();
        assert_eq!(g.limit("m", Instant::now()), 0);
    }

    /// The discriminator that makes string matching unnecessary: one key being
    /// rebuffed over and over is a lane problem, and benching that lane is the
    /// right answer. Governing the model here would throttle every healthy key
    /// because one key is sick.
    #[test]
    fn repeated_rebuffs_on_one_key_do_not_indict_the_model() {
        let g = governor();
        let now = Instant::now();
        for _ in 0..10 {
            g.note_rebuff("m", 0, now);
        }
        assert_eq!(g.limit("m", now), 0);
    }

    /// Independent per-key limiters do not fail together by chance, so the same
    /// model being rebuffed on two different keys within seconds is evidence the
    /// constraint is the model — no knowledge of the error wording required.
    #[test]
    fn rebuffs_across_distinct_keys_indict_the_model() {
        let g = governor();
        let now = Instant::now();
        g.note_rebuff("m", 0, now);
        assert_eq!(g.limit("m", now), 0, "one key is not yet evidence");
        g.note_rebuff("m", 1, now);
        assert!(g.limit("m", now) > 0, "two distinct keys indicts the model");
    }

    #[test]
    fn evidence_older_than_the_window_is_not_counted() {
        let g = governor();
        let start = Instant::now();
        g.note_rebuff("m", 0, start);
        // The first rebuff has aged out by the time the second key fails, so the
        // two never coexist as evidence and the model stays ungoverned.
        let later = start + EVIDENCE_WINDOW + Duration::from_secs(1);
        g.note_rebuff("m", 1, later);
        assert_eq!(g.limit("m", later), 0);
    }

    #[test]
    fn one_models_pressure_does_not_govern_another() {
        let g = governor();
        let now = Instant::now();
        g.note_rebuff("busy", 0, now);
        g.note_rebuff("busy", 1, now);
        assert!(g.limit("busy", now) > 0);
        assert_eq!(g.limit("quiet", now), 0, "pressure is per model");
    }

    #[test]
    fn a_governed_model_admits_up_to_its_cap_then_refuses() {
        let g = governor();
        let now = Instant::now();
        // Four in flight when the pressure shows up, so the cap lands at two.
        let held: Vec<_> = (0..4).map(|_| admit(&g, "m", now).unwrap()).collect();
        g.note_rebuff("m", 0, now);
        g.note_rebuff("m", 1, now);
        assert_eq!(g.limit("m", now), 2);
        drop(held);

        let _a = admit(&g, "m", now).expect("first fits under the cap");
        let _b = admit(&g, "m", now).expect("second fits under the cap");
        assert!(admit(&g, "m", now).is_none(), "third exceeds the cap");
    }

    #[test]
    fn a_permit_frees_its_slot_on_drop() {
        let g = governor();
        let now = Instant::now();
        let held: Vec<_> = (0..2).map(|_| admit(&g, "m", now).unwrap()).collect();
        g.note_rebuff("m", 0, now);
        g.note_rebuff("m", 1, now);
        drop(held);
        assert_eq!(g.inflight("m"), 0);
        assert!(admit(&g, "m", now).is_some(), "freed slots are reusable");
    }

    #[test]
    fn an_ungoverned_model_admits_without_limit() {
        let g = governor();
        let now = Instant::now();
        let held: Vec<_> = (0..64).map(|_| admit(&g, "m", now)).collect();
        assert!(held.iter().all(|p| p.is_some()));
    }

    #[test]
    fn pressured_reports_only_governed_models() {
        let g = governor();
        let now = Instant::now();
        let _quiet = admit(&g, "quiet", now).unwrap();
        assert!(g.pressured(now).is_empty(), "nothing is under pressure yet");

        g.note_rebuff("busy", 0, now);
        g.note_rebuff("busy", 1, now);
        let reported = g.pressured(now);
        assert_eq!(reported.len(), 1, "only the governed model is reported");
        assert_eq!(reported[0].model, "busy");
        assert!(reported[0].limit > 0);
    }

    /// Observed live against NVIDIA: one episode of pressure fails every
    /// in-flight request at once, and cutting on each rebuff ratcheted a model
    /// 6 → 5 → 4 → 3 → 1 concurrent in seconds. Each cut shrinks in-flight,
    /// which shrinks the next cut — a spiral to 1 that no amount of provider
    /// capacity can escape.
    #[test]
    fn a_burst_of_rebuffs_from_one_episode_cuts_only_once() {
        let g = governor();
        let now = Instant::now();
        let _held: Vec<_> = (0..8).map(|_| admit(&g, "m", now).unwrap()).collect();
        for lane in 0..8 {
            g.note_rebuff("m", lane, now);
        }
        assert_eq!(
            g.limit("m", now),
            4,
            "eight rebuffs from one episode must halve once, not eight times"
        );
    }

    /// Measured live over five minutes: a cap already down at 3 kept being cut
    /// on rebuffs that arrived with only 2 in flight, reaching 1 and staying
    /// there while throughput decayed 252 -> 12 rpm.
    ///
    /// A rebuff that arrives while we are *under* our own cap is not evidence
    /// the cap is too generous — our gate was not the constraint. The provider's
    /// pool is shared, so that pressure is somebody else's load, and cutting for
    /// it means one busy neighbour can ratchet us to a standstill.
    #[test]
    fn pressure_below_the_cap_does_not_cut_further() {
        let g = governor();
        let start = Instant::now();
        let held: Vec<_> = (0..8).map(|_| admit(&g, "m", start).unwrap()).collect();
        g.note_rebuff("m", 0, start);
        g.note_rebuff("m", 1, start);
        assert_eq!(
            g.limit("m", start),
            4,
            "first cut halves observed concurrency"
        );
        drop(held);

        // Now only two requests are in flight — well under the cap of 4.
        let _two: Vec<_> = (0..2).map(|_| admit(&g, "m", start).unwrap()).collect();
        let later = start + ADJUST_COOLDOWN + Duration::from_secs(1);
        g.note_rebuff("m", 2, later);
        g.note_rebuff("m", 3, later);
        assert_eq!(
            g.limit("m", later),
            4,
            "our gate was not the constraint, so the cap must hold"
        );
    }

    #[test]
    fn a_cap_never_falls_below_the_floor() {
        let g = governor();
        let mut now = Instant::now();
        // Drive it as hard as possible: always rebuff at exactly the cap.
        for round in 0..12 {
            let limit = g.limit("m", now).max(1);
            let held: Vec<_> = (0..limit).filter_map(|_| admit(&g, "m", now)).collect();
            g.note_rebuff("m", round * 2, now);
            g.note_rebuff("m", round * 2 + 1, now);
            drop(held);
            now += ADJUST_COOLDOWN + Duration::from_secs(1);
        }
        assert!(
            g.limit("m", now) >= MIN_LIMIT,
            "collapsed to {}",
            g.limit("m", now)
        );
    }

    #[test]
    fn a_stable_model_climbs_back_one_permit_at_a_time() {
        let g = governor();
        let start = Instant::now();
        let held: Vec<_> = (0..8).map(|_| admit(&g, "m", start).unwrap()).collect();
        g.note_rebuff("m", 0, start);
        g.note_rebuff("m", 1, start);
        drop(held);
        assert_eq!(g.limit("m", start), 4);

        let after_one = start + GROW_INTERVAL + Duration::from_secs(1);
        assert_eq!(
            g.limit("m", after_one),
            5,
            "one stable interval, one permit"
        );
        let after_two = after_one + GROW_INTERVAL + Duration::from_secs(1);
        assert_eq!(g.limit("m", after_two), 6);
    }

    #[test]
    fn growth_does_not_resurrect_an_ungoverned_model() {
        let g = governor();
        let now = Instant::now();
        let much_later = now + GROW_INTERVAL * 10;
        assert_eq!(g.limit("never-seen", much_later), 0);
    }

    #[test]
    fn a_quiet_model_returns_to_ungoverned() {
        let g = governor();
        let start = Instant::now();
        g.note_rebuff("m", 0, start);
        g.note_rebuff("m", 1, start);
        assert!(g.limit("m", start) > 0);
        let much_later = start + DISSOLVE_AFTER + Duration::from_secs(1);
        assert_eq!(
            g.limit("m", much_later),
            0,
            "the provider's ceiling moves with other tenants; a stale cap is wrong"
        );
    }

    /// R4-DissolveStaleLimit does not reproduce: dissolving clears a stale
    /// adaptive limit to ungoverned, while a configured static cap still holds.
    #[test]
    fn dissolving_clears_the_adaptive_limit_and_keeps_a_static_cap() {
        let g = governor();
        let start = Instant::now();
        g.note_rebuff("adaptive", 0, start);
        g.note_rebuff("adaptive", 1, start);
        g.set_static_caps(&static_caps(&[("capped", 5)]));
        g.note_rebuff("capped", 0, start);
        g.note_rebuff("capped", 1, start);
        assert!(g.limit("adaptive", start) > 0);
        assert!(g.limit("capped", start) > 0);

        let quiet = start + DISSOLVE_AFTER + Duration::from_secs(1);
        assert_eq!(
            g.limit("adaptive", quiet),
            0,
            "dissolve must clear the stale adaptive cap"
        );
        assert_eq!(
            g.limit("capped", quiet),
            5,
            "dissolve must still honour the configured static cap"
        );
    }

    // --- Static per-model caps (S3, S4) ------------------------------------

    fn static_caps(pairs: &[(&str, usize)]) -> HashMap<String, usize> {
        pairs.iter().map(|(m, n)| (m.to_string(), *n)).collect()
    }

    /// S3: a configured static cap is enforced before any rebuff — the adaptive
    /// governor has not indicted the model, yet the gate admits only up to the
    /// configured number concurrently.
    #[test]
    fn a_static_cap_gates_admission_without_any_rebuff() {
        let g = governor();
        g.set_static_caps(&static_caps(&[("m", 2)]));
        let now = Instant::now();
        assert_eq!(g.limit("m", now), 2);
        let _a = admit(&g, "m", now).expect("first fits under the static cap");
        let _b = admit(&g, "m", now).expect("second fits under the static cap");
        assert!(
            admit(&g, "m", now).is_none(),
            "third exceeds the static cap"
        );
    }

    /// S3: the static cap is a ceiling. Once the adaptive governor has indicted
    /// the model, the effective cap is the smaller of the two, so adaptive
    /// pressure may still cut a model below the configured value.
    #[test]
    fn an_adaptive_cut_can_drop_below_the_static_cap() {
        let g = governor();
        g.set_static_caps(&static_caps(&[("m", 5)]));
        let now = Instant::now();
        assert_eq!(
            g.limit("m", now),
            5,
            "an ungoverned model starts at the configured cap"
        );
        let held: Vec<_> = (0..5).filter_map(|_| admit(&g, "m", now)).collect();
        g.note_rebuff("m", 0, now);
        g.note_rebuff("m", 1, now);
        assert_eq!(
            g.limit("m", now),
            2,
            "adaptive pressure cuts to min(adaptive, static)"
        );
        drop(held);
    }

    /// S3: growth may never climb past a configured static ceiling.
    #[test]
    fn adaptive_growth_never_climbs_past_the_static_cap() {
        let g = governor();
        g.set_static_caps(&static_caps(&[("m", 5)]));
        let mut now = Instant::now();
        let held: Vec<_> = (0..5).filter_map(|_| admit(&g, "m", now)).collect();
        g.note_rebuff("m", 0, now);
        g.note_rebuff("m", 1, now);
        drop(held);
        assert_eq!(g.limit("m", now), 2);

        let mut reached = 2;
        for _ in 0..8 {
            now += GROW_INTERVAL + Duration::from_secs(1);
            reached = g.limit("m", now);
            assert!(
                reached <= 5,
                "growth climbed to {reached}, past the static cap"
            );
        }
        assert_eq!(reached, 5, "growth may climb back up to the configured cap");
    }

    /// S3 says the effective cap is the smaller of adaptive and static, so a
    /// lower static cap caps an adaptive limit that was already higher.
    #[test]
    fn a_lower_static_cap_caps_an_engaged_adaptive_limit() {
        let g = governor();
        let now = Instant::now();
        let held: Vec<_> = (0..8).map(|_| admit(&g, "m", now).unwrap()).collect();
        g.note_rebuff("m", 0, now);
        g.note_rebuff("m", 1, now);
        drop(held);
        assert_eq!(g.limit("m", now), 4);
        g.set_static_caps(&static_caps(&[("m", 2)]));
        assert_eq!(
            g.limit("m", now),
            2,
            "the static ceiling must cap an engaged adaptive limit"
        );
    }

    /// PRESERVE for S3: models without a configured static cap keep the exact
    /// ungoverned behavior — 0 in the limit and admission without a cap.
    #[test]
    fn a_model_without_a_static_cap_keeps_the_ungoverned_behavior() {
        let g = governor();
        g.set_static_caps(&static_caps(&[("capped", 2)]));
        let now = Instant::now();
        assert_eq!(g.limit("other", now), 0);
        let held: Vec<_> = (0..16).map(|_| admit(&g, "other", now)).collect();
        assert!(held.iter().all(|p| p.is_some()));
    }

    /// S4: every model with a configured static cap appears in the pressure
    /// report with its limit and live inflight count, even when the adaptive
    /// governor never indicted it.
    #[test]
    fn pressured_reports_statically_capped_models_before_any_rebuff() {
        let g = governor();
        g.set_static_caps(&static_caps(&[("capped", 5)]));
        let now = Instant::now();
        assert_eq!(
            g.pressured(now),
            vec![ModelPressure {
                model: "capped".into(),
                limit: 5,
                inflight: 0,
            }]
        );
        let _two: Vec<_> = (0..2).map(|_| admit(&g, "capped", now).unwrap()).collect();
        let reported = g.pressured(now);
        assert_eq!(reported[0].limit, 5);
        assert_eq!(reported[0].inflight, 2);
    }

    /// Security review: `admit` and `note_rebuff` create a map entry per
    /// client-supplied model name, so without a cap the map grows as far as a
    /// caller cares to push it. Past `MAX_MODEL_ENTRIES` new names are ignored
    /// the way metrics folds its series past `MAX_SERIES`; already-tracked
    /// models keep governing normally, and an untracked one beyond the cap is
    /// still admitted (ungoverned) rather than refused.
    #[test]
    fn the_tracked_model_map_is_bounded() {
        let g = governor();
        let now = Instant::now();

        // A model tracked before the map filled still governs normally.
        let held: Vec<_> = (0..4).map(|_| admit(&g, "tracked", now).unwrap()).collect();
        g.note_rebuff("tracked", 0, now);
        g.note_rebuff("tracked", 1, now);
        drop(held);
        assert!(g.limit("tracked", now) > 0, "a tracked model still governs");

        for i in 0..(MAX_MODEL_ENTRIES + 100) {
            admit(&g, &format!("m{i}"), now);
            g.note_rebuff(&format!("n{i}"), 0, now);
        }
        let len = g.models.lock().unwrap().len();
        assert!(len <= MAX_MODEL_ENTRIES, "model map grew to {len}");

        // An untracked model beyond the cap is admitted ungoverned, not refused.
        assert!(
            admit(&g, "beyond-the-cap", now).is_some(),
            "a new model past the cap must still be served, just ungoverned"
        );
    }

    /// A settings save replaces the whole map, so a model omitted from the new
    /// map must lose its static cap and stop appearing in the pressure report.
    #[test]
    fn replacing_the_static_caps_drops_models_no_longer_configured() {
        let g = governor();
        let now = Instant::now();
        g.set_static_caps(&static_caps(&[("old", 5)]));
        assert_eq!(g.pressured(now).len(), 1);
        g.set_static_caps(&static_caps(&[("new", 3)]));
        let reported = g.pressured(now);
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].model, "new");
        assert_eq!(g.limit("old", now), 0);
    }
}
