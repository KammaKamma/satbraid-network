#![no_main]

//! A goal arrives from whoever can reach a discovery surface, and its digest is what funders bind
//! money-adjacent decisions to. Two properties are worth fuzzing: parsing never panics, and a goal
//! that survives parsing round-trips to the identical document *and the identical criterion*.

use libfuzzer_sys::fuzz_target;
use satbraid_market::goal::FundingGoal;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(goal) = FundingGoal::from_description(text) {
            let criterion = goal.criterion().expect("a parsed goal has a criterion");
            let encoded = goal.to_description().expect("a parsed goal can be encoded");
            let reparsed = FundingGoal::from_description(&encoded).unwrap();
            assert_eq!(reparsed, goal);
            assert_eq!(reparsed.criterion().unwrap(), criterion);
        }
    }
});
