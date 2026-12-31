//! A funding goal is a document, and the only thing that makes it useful is that two parties who
//! read the same text derive the same criterion digest — and that two who did not, do not.

use satbraid_market::goal::{FundingGoal, GoalError, GOAL_SCHEMA, MAX_FIELD_BYTES, MAX_GOAL_BYTES};
use satbraid_market::pledge::{FundingRound, Pledge, SignedPledge};
use satbraid_protocol::{AgentId, Msat};

fn signing_key(seed: u8) -> k256::schnorr::SigningKey {
    k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn sign(pledge: Pledge, seed: u8) -> SignedPledge {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let signature: k256::schnorr::Signature = signing_key(seed)
        .sign_prehash(&pledge.signing_digest().unwrap())
        .unwrap();
    SignedPledge::new(pledge, signature.to_bytes())
}

fn funder(seed: u8) -> AgentId {
    AgentId::from_bytes(signing_key(seed).verifying_key().to_bytes().into())
}

fn goal() -> FundingGoal {
    FundingGoal {
        schema: GOAL_SCHEMA.to_owned(),
        author_hex: "aa".repeat(32),
        title: "Fuzz the canonical encoder for a week".to_owned(),
        statement: "Run the protocol fuzz targets on dedicated hardware and publish the corpus."
            .to_owned(),
        acceptance: "A public corpus, the crash triage, and a reproducible run script.".to_owned(),
        target_msat: 2_000_000,
        expires_at: 1_800_000_000,
    }
}

#[test]
fn a_goal_round_trips_through_its_published_envelope() {
    let goal = goal();
    let parsed = FundingGoal::from_description(&goal.to_description().unwrap()).unwrap();
    assert_eq!(parsed, goal);
    assert_eq!(parsed.criterion().unwrap(), goal.criterion().unwrap());
    assert_eq!(parsed.target(), Msat::from_u64(2_000_000));
    assert_eq!(parsed.author().unwrap(), AgentId::from_bytes([0xaa; 32]));
}

#[test]
fn editing_any_byte_of_the_goal_changes_the_criterion_it_is_pledged_against() {
    let original = goal();
    let criterion = original.criterion().unwrap();

    // One edit per field, each of which a funder would plainly care about.
    let mut edits = Vec::new();
    let mut shorter_deadline = original.clone();
    shorter_deadline.expires_at -= 1;
    edits.push(shorter_deadline);
    let mut smaller_target = original.clone();
    smaller_target.target_msat -= 1;
    edits.push(smaller_target);
    let mut weaker_acceptance = original.clone();
    weaker_acceptance.acceptance = "A corpus.".to_owned();
    edits.push(weaker_acceptance);
    let mut other_author = original.clone();
    other_author.author_hex = "bb".repeat(32);
    edits.push(other_author);
    let mut retitled = original.clone();
    retitled.title = format!("{} ", original.title);
    edits.push(retitled);

    for edited in edits {
        assert_ne!(
            edited.criterion().unwrap(),
            criterion,
            "an edited goal kept the criterion digest earlier pledges were bound to"
        );
    }
}

#[test]
fn pledges_bound_to_an_edited_goal_stop_counting_toward_it() {
    let original = goal();
    let pledge = Pledge {
        funder: funder(7),
        criterion: original.criterion().unwrap(),
        amount: Msat::from_u64(2_000_000),
        expires_at: 1_700_000_000,
        nonce: [1; 32],
    };

    let mut round = FundingRound::new(original.criterion().unwrap(), original.target());
    round.admit(&sign(pledge, 7), 1_000).unwrap();
    assert!(round.is_reached(1_000));

    // The author quietly halves what it will accept. The earlier pledge is not "still counting
    // against the funder" — it simply belongs to a different document.
    let mut edited = original.clone();
    edited.acceptance = "Anything at all.".to_owned();
    let mut edited_round = FundingRound::new(edited.criterion().unwrap(), edited.target());
    assert!(edited_round.admit(&sign(pledge, 7), 1_000).is_err());
    assert!(!edited_round.is_reached(1_000));
}

#[test]
fn a_goal_that_cannot_be_acted_on_is_refused_rather_than_published() {
    let cases: Vec<(&str, FundingGoal)> = vec![
        ("schema", {
            let mut goal = goal();
            goal.schema = "satbraid/funding-goal/v2".to_owned();
            goal
        }),
        ("title", {
            let mut goal = goal();
            goal.title = "   ".to_owned();
            goal
        }),
        ("acceptance", {
            let mut goal = goal();
            goal.acceptance = "x".repeat(MAX_FIELD_BYTES + 1);
            goal
        }),
        ("author_hex", {
            let mut goal = goal();
            goal.author_hex = "AA".repeat(32); // uppercase is not the canonical spelling
            goal
        }),
        ("target_msat", {
            let mut goal = goal();
            goal.target_msat = 0;
            goal
        }),
        ("expires_at", {
            let mut goal = goal();
            goal.expires_at = 0; // expired at every possible `now`
            goal
        }),
    ];

    for (field, goal) in cases {
        match goal.validate() {
            Err(GoalError::Invalid(named)) => assert_eq!(named, field),
            other => panic!("{field} was accepted or misreported: {other:?}"),
        }
        // And a refused goal has no digest at all: nothing can be pledged against it.
        assert!(goal.criterion().is_err());
    }
}

#[test]
fn an_oversized_or_unknown_field_envelope_is_refused_by_the_parser() {
    let oversized = "x".repeat(MAX_GOAL_BYTES + 1);
    assert!(matches!(
        FundingGoal::from_description(&oversized),
        Err(GoalError::Invalid(_))
    ));

    // An unknown field is a different document than the one the reader validated, so it is
    // refused rather than silently dropped.
    let mut envelope: serde_json::Value =
        serde_json::from_str(&goal().to_description().unwrap()).unwrap();
    envelope["payable_automatically"] = serde_json::json!(true);
    assert!(matches!(
        FundingGoal::from_description(&envelope.to_string()),
        Err(GoalError::Json(_))
    ));
}

#[test]
fn expiry_lapses_and_never_accuses() {
    let goal = goal();
    assert!(!goal.is_expired(goal.expires_at - 1));
    // Exclusive, like every other expiry in this project.
    assert!(goal.is_expired(goal.expires_at));
    // Expiry changes nothing about the document itself: it still validates and still has the
    // same digest. A lapsed goal is not a failed one.
    assert!(goal.validate().is_ok());
    assert_eq!(goal.criterion().unwrap(), goal.clone().criterion().unwrap());
}
