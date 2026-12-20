//! Tests for the execution trace: hand-computed fixed traces for every
//! rule family (each pinned to its interpreter rule or a published hash
//! vector), an exhaustive failure-class table, the step-bound truncation,
//! and randomized never-panic runs over arbitrary scripts.

use super::{MAX_STEPS, StepError, Verdict, trace};
use crate::test_util::random_seed;
use crate::{AsmMode, MAX_SUPPORTED_WIDTH, assemble, scriptnum};
use bitcoin::ScriptBuf;
use bitcoin::hex::DisplayHex;
use rstest::rstest;
use strum::IntoEnumIterator;

/// Assembles a token string (minimal mode) for tracing.
fn script(tokens: &str) -> ScriptBuf {
    assemble(tokens, AsmMode::Minimal).unwrap()
}

/// A truthy one-byte element.
fn one() -> Vec<u8> {
    vec![1]
}

/// Simple completion: pushes and ADD leave one minimal number.
#[test]
fn pushes_and_add_complete() {
    let report = trace(&script("2 3 OP_ADD"), Vec::new());
    assert_eq!(report.steps.len(), 3);
    assert_eq!(
        report.verdict,
        Verdict::Completed {
            final_stack: vec![vec![5]]
        }
    );
}

/// The initial stack carries the scriptSig's pushes; byte equality is
/// byte-exact, never numeric (Core's OP_EQUAL compares valtypes).
#[test]
fn initial_stack_and_byte_equality() {
    let report = trace(&script("1 OP_EQUAL"), vec![vec![0x01, 0x00]]);
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::FinalStackFalsy
        }
    );
}

/// Core's CastToBool: [0x80] (negative zero) is false for OP_IF. As a
/// NUMERIC operand the same bytes are nonminimal (the minimal encoding of
/// zero is empty), which is a separate rule.
#[test]
fn negative_zero_is_false() {
    let report = trace(
        &ScriptBuf::from_bytes(vec![0x01, 0x80, 0x63, 0x68]),
        Vec::new(),
    );
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::FinalStackEmpty
        }
    );
    let numeric = trace(&script("OP_NOT"), vec![vec![0x80]]);
    assert_eq!(
        numeric.verdict,
        Verdict::Failed {
            error: StepError::NonMinimalNumber
        }
    );
}

/// OP_IF takes the first branch; the ELSE branch stays unexecuted.
#[test]
fn if_takes_the_true_branch() {
    let report = trace(&script("1 OP_IF 2 OP_ELSE 3 OP_ENDIF"), Vec::new());
    assert_eq!(report.steps.len(), 6);
    assert_eq!(
        report.verdict,
        Verdict::Completed {
            final_stack: vec![vec![2]]
        }
    );
}

/// NOTIF with a falsy top takes the first branch too.
#[test]
fn notif_takes_the_falsy_branch() {
    let report = trace(&script("0 OP_NOTIF 7 OP_ENDIF"), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Completed {
            final_stack: vec![vec![7]]
        }
    );
}

/// Unexecuted pushes do not execute and leave the stack alone.
#[test]
fn dead_branch_pushes_do_not_execute() {
    let report = trace(&script("0 OP_IF 0xdeadbeef OP_ENDIF"), Vec::new());
    let dead = &report.steps[2];
    assert_eq!(dead.opcode, "OP_PUSHBYTES_4");
    assert_eq!(dead.stack_size, 0);
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::FinalStackEmpty
        }
    );
}

/// The 520-byte element limit applies even to unexecuted pushes
/// (interpreter.cpp:446 sits outside the fExec guard).
#[test]
fn oversize_element_fails_even_unexecuted() {
    let dead_push = format!("0 OP_IF 0x{} OP_ENDIF", "ab".repeat(521));
    let report = trace(&script(&dead_push), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::ElementTooLarge
        }
    );
}

/// Disabled opcodes fail even unexecuted (CVE-2010-5137 guard,
/// interpreter.cpp:455-473).
#[test]
fn disabled_opcode_fails_even_unexecuted() {
    let report = trace(&script("0 OP_IF OP_CAT OP_ENDIF"), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::DisabledOpcode
        }
    );
}

/// OP_VERIF fails even unexecuted: it sits inside the OP_IF..OP_ENDIF
/// range the interpreter's switch processes regardless of execution state.
#[test]
fn verif_fails_even_unexecuted() {
    let report = trace(&script("0 OP_IF OP_VERIF OP_ENDIF"), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::InvalidOpcode
        }
    );
}

/// OP_VER is bad opcode when executed, and an unexecuted one is skipped.
#[test]
fn ver_executed_fails_unexecuted_is_skipped() {
    let executed = trace(&script("OP_VER"), Vec::new());
    assert_eq!(
        executed.verdict,
        Verdict::Failed {
            error: StepError::InvalidOpcode
        }
    );
    let skipped = trace(
        &ScriptBuf::from_bytes(vec![0x00, 0x63, 0x62, 0x68]),
        Vec::new(),
    );
    assert_eq!(
        skipped.verdict,
        Verdict::Failed {
            error: StepError::FinalStackEmpty
        }
    );
}

/// An undefined opcode byte fails when executed and is skipped unexecuted.
#[test]
fn undefined_opcode_executed_fails() {
    let executed = trace(&ScriptBuf::from_bytes(vec![0xbb]), Vec::new());
    assert_eq!(
        executed.verdict,
        Verdict::Failed {
            error: StepError::InvalidOpcode
        }
    );
    let skipped = trace(
        &ScriptBuf::from_bytes(vec![0x00, 0x63, 0xbb, 0x68]),
        Vec::new(),
    );
    assert_eq!(
        skipped.verdict,
        Verdict::Failed {
            error: StepError::FinalStackEmpty
        }
    );
}

/// The 201-opcode count covers unexecuted non-push opcodes too.
#[test]
fn opcode_count_covers_unexecuted_opcodes() {
    let mut tokens = "0 OP_IF ".to_string();
    tokens.push_str(&"OP_NOP ".repeat(202));
    tokens.push_str("OP_ENDIF");
    let report = trace(&script(&tokens), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::OpcodeCountExceeded
        }
    );
}

/// Exactly 201 counted opcodes complete.
#[test]
fn exactly_201_counted_opcodes_complete() {
    let mut tokens = "OP_NOP ".repeat(201);
    tokens.push('1');
    let report = trace(&script(&tokens), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Completed {
            final_stack: vec![one()]
        }
    );
}

/// The combined 1000-element stack bound fails after the executed opcode.
#[test]
fn stack_bound_fails_after_the_opcode() {
    let initial: Vec<Vec<u8>> = (0..1000).map(|_| vec![1u8; 1]).collect();
    let report = trace(&script("OP_DUP"), initial);
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::StackSizeExceeded
        }
    );
}

/// The altstack round trips; FROMALTSTACK on an empty altstack fails.
#[test]
fn altstack_round_trip() {
    let report = trace(&script("7 OP_TOALTSTACK OP_FROMALTSTACK"), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Completed {
            final_stack: vec![vec![7]]
        }
    );
    let empty = trace(&script("OP_FROMALTSTACK"), Vec::new());
    assert_eq!(
        empty.verdict,
        Verdict::Failed {
            error: StepError::AltStackTooShort
        }
    );
}

/// Hash opcodes: published digests for "abc" (NIST/FIPS vectors for
/// SHA-256 and SHA-1, the RIPEMD-160 spec suite).
#[rstest]
fn hash_opcodes_push_published_digests(
    #[values(
        ("OP_SHA256", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        ("OP_RIPEMD160", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        ("OP_SHA1", "a9993e364706816aba3e25717850c26c9cd0d89d")
    )]
    case: (&str, &str),
) {
    let (opcode, digest) = case;
    let report = trace(&script(&format!("0x616263 {opcode}")), Vec::new());
    match report.verdict {
        Verdict::Completed { final_stack } => {
            assert_eq!(final_stack[0].as_hex().to_string(), digest);
        }
        other => panic!("expected completion, got {other:?}"),
    }
}

/// A minimal push of [0x01] is nonminimal (OP_1 exists) and fails when
/// executed; the same push in a dead branch passes.
#[test]
fn nonminimal_push_fails_only_when_executed() {
    let executed = trace(&ScriptBuf::from_bytes(vec![0x01, 0x01]), Vec::new());
    assert_eq!(
        executed.verdict,
        Verdict::Failed {
            error: StepError::NonMinimalPush
        }
    );
    let dead = trace(
        &ScriptBuf::from_bytes(vec![0x00, 0x63, 0x01, 0x01, 0x68]),
        Vec::new(),
    );
    assert_eq!(
        dead.verdict,
        Verdict::Failed {
            error: StepError::FinalStackEmpty
        }
    );
}

/// Numeric operands cap at 4 bytes even when the value would fit i64.
#[test]
fn five_byte_operand_fails() {
    let report = trace(&script("0x000000000001 1 OP_ADD"), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::NumberTooWide
        }
    );
}

/// Results may exceed the 4-byte operand range (interpreter.cpp's CLTV
/// comment): 4-byte-max plus one is a 5-byte result on the stack.
#[test]
fn results_may_exceed_the_operand_width() {
    let report = trace(&script("2147483647 1 OP_ADD"), Vec::new());
    let expected = scriptnum::encode(2147483648, MAX_SUPPORTED_WIDTH).unwrap();
    assert_eq!(
        report.verdict,
        Verdict::Completed {
            final_stack: vec![expected]
        }
    );
}

/// OP_WITHIN: min <= x < max, at both boundaries.
#[rstest]
fn within_boundaries(
    #[values((5, 3, 7, true), (3, 3, 7, true), (7, 3, 7, false), (2, 3, 7, false))] case: (
        i64,
        i64,
        i64,
        bool,
    ),
) {
    let (x, min, max, expected) = case;
    let tokens = format!("{x} {min} {max} OP_WITHIN");
    let report = trace(&script(&tokens), Vec::new());
    if expected {
        assert_eq!(
            report.verdict,
            Verdict::Completed {
                final_stack: vec![one()]
            }
        );
    } else {
        // A false verdict on an otherwise-empty stack fails the script.
        assert_eq!(
            report.verdict,
            Verdict::Failed {
                error: StepError::FinalStackFalsy
            }
        );
    }
}

/// OP_CHECKMULTISIG: the key count check runs before the
/// transaction-dependent refusal.
#[test]
fn multisig_key_count_is_checked() {
    let report = trace(&script("21 OP_CHECKMULTISIG"), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::MultisigCountInvalid
        }
    );
}

/// A well-formed m-of-n stack reaches the transaction-dependent refusal
/// (signature checks need the spending transaction).
#[test]
fn multisig_refuses_at_the_transaction_boundary() {
    let report = trace(&script("2 2 2 OP_CHECKMULTISIG"), vec![one(), one(), one()]);
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::NeedsTransactionContext
        }
    );
}

/// OP_CLTV/OP_CSV decode their 5-byte argument, then refuse: the locktime
/// and sequence checks need the spending transaction.
#[test]
fn timelock_opcodes_refuse_at_the_transaction_boundary() {
    let locktime = trace(&script("500000 OP_CLTV"), Vec::new());
    assert_eq!(
        locktime.verdict,
        Verdict::Failed {
            error: StepError::NeedsTransactionContext
        }
    );
    let sequence = trace(&script("4194304 OP_CSV"), Vec::new());
    assert_eq!(
        sequence.verdict,
        Verdict::Failed {
            error: StepError::NeedsTransactionContext
        }
    );
}

/// OP_CHECKSIG refuses at the transaction boundary; OP_CHECKSIGADD is bad
/// opcode outside tapscript (interpreter.cpp's sigversion check).
#[test]
fn signature_family_refusals() {
    let checksig = trace(&script("1 1 OP_CHECKSIG"), Vec::new());
    assert_eq!(
        checksig.verdict,
        Verdict::Failed {
            error: StepError::NeedsTransactionContext
        }
    );
    let checksigadd = trace(&script("0 1 1 OP_CHECKSIGADD"), Vec::new());
    assert_eq!(
        checksigadd.verdict,
        Verdict::Failed {
            error: StepError::InvalidOpcode
        }
    );
}

/// A truncated push fails the run (the interpreter's GetOp failure),
/// executed or not.
#[test]
fn truncated_push_fails() {
    let executed = trace(&ScriptBuf::from_bytes(vec![0x4c, 0x20, 0x01]), Vec::new());
    assert_eq!(
        executed.verdict,
        Verdict::Failed {
            error: StepError::MalformedPush
        }
    );
    let unexecuted = trace(
        &ScriptBuf::from_bytes(vec![0x00, 0x63, 0x4c, 0x20, 0x01, 0x68]),
        Vec::new(),
    );
    assert_eq!(
        unexecuted.verdict,
        Verdict::Failed {
            error: StepError::MalformedPush
        }
    );
}

/// Unbalanced conditionals fail at the opcode that breaks the structure.
#[test]
fn unbalanced_conditionals_fail() {
    let cases = [
        ("OP_ELSE", 1usize),
        ("OP_ENDIF", 1usize),
        ("1 OP_IF", 2usize),
        ("1 OP_IF OP_ENDIF OP_ENDIF", 4usize),
    ];
    for (tokens, expected_steps) in cases {
        let report = trace(&script(tokens), Vec::new());
        match report.verdict {
            Verdict::Failed {
                error: StepError::UnbalancedConditional,
            } => {}
            other => panic!("{tokens}: expected UnbalancedConditional, got {other:?}"),
        }
        assert_eq!(report.steps.len(), expected_steps);
    }
}

/// Step sizes are the state the instruction observed.
#[test]
fn step_sizes_report_the_observed_state() {
    let report = trace(&script("1 OP_DUP"), Vec::new());
    assert_eq!(report.steps[0].stack_size, 0);
    assert_eq!(report.steps[1].stack_size, 1);
    assert_eq!(report.steps[1].opcode, "OP_DUP");
    assert_eq!(report.steps[1].altstack_size, 0);
}

/// The 10000-byte consensus script bound fails at entry with no steps.
#[test]
fn oversize_script_fails_at_entry() {
    let report = trace(&script(&"0x2a2a ".repeat(5001)), Vec::new());
    assert_eq!(
        report.verdict,
        Verdict::Failed {
            error: StepError::ScriptTooLarge
        }
    );
    assert!(report.steps.is_empty());
}

/// The trace's step bound stops pathological scripts with a Truncated
/// verdict (1002 one-byte instructions stay inside the script-size
/// limit).
#[test]
fn step_bound_truncates() {
    let mut bytes = vec![0x51u8; 1001];
    bytes.push(0x75);
    let report = trace(&ScriptBuf::from_bytes(bytes), Vec::new());
    assert_eq!(report.steps.len(), MAX_STEPS);
    assert_eq!(report.verdict, Verdict::Truncated);
}

/// Exhaustive failure-class coverage: every variant has a pinned fixture,
/// except ArithmeticOverflow (unreachable under the 4-byte operand cap;
/// the guard exists for an upstream width change).
#[test]
fn every_failure_class_has_a_fixture() {
    let covered: Vec<(StepError, ScriptBuf, Vec<Vec<u8>>)> = vec![
        (StepError::StackTooShort, script("OP_DROP"), Vec::new()),
        (
            StepError::AltStackTooShort,
            script("OP_FROMALTSTACK"),
            Vec::new(),
        ),
        (
            StepError::ElementTooLarge,
            script(&format!("0x{}", "ab".repeat(521))),
            Vec::new(),
        ),
        (
            StepError::OpcodeCountExceeded,
            script(&"OP_NOP ".repeat(202)),
            Vec::new(),
        ),
        (
            StepError::StackSizeExceeded,
            script("OP_DUP"),
            (0..1000).map(|_| vec![1u8; 1]).collect(),
        ),
        (StepError::DisabledOpcode, script("OP_CAT"), Vec::new()),
        (
            StepError::InvalidOpcode,
            ScriptBuf::from_bytes(vec![0xbb]),
            Vec::new(),
        ),
        (StepError::OpReturn, script("OP_RETURN"), Vec::new()),
        (StepError::VerifyFailed, script("0 OP_VERIFY"), Vec::new()),
        (
            StepError::EqualVerifyFailed,
            script("1 2 OP_EQUALVERIFY"),
            Vec::new(),
        ),
        (
            StepError::NumEqualVerifyFailed,
            script("1 2 OP_NUMEQUALVERIFY"),
            Vec::new(),
        ),
        (
            StepError::NonMinimalNumber,
            script("0x0100 1 OP_ADD"),
            Vec::new(),
        ),
        (
            StepError::NumberTooWide,
            script("0x000000000001 1 OP_ADD"),
            Vec::new(),
        ),
        (
            StepError::NonMinimalPush,
            ScriptBuf::from_bytes(vec![0x01, 0x01]),
            Vec::new(),
        ),
        (
            StepError::ScriptTooLarge,
            script(&"0x2a2a ".repeat(5001)),
            Vec::new(),
        ),
        (
            StepError::UnbalancedConditional,
            script("OP_ELSE"),
            Vec::new(),
        ),
        (
            StepError::MalformedPush,
            ScriptBuf::from_bytes(vec![0x4c, 0x20, 0x01]),
            Vec::new(),
        ),
        (StepError::FinalStackEmpty, script("OP_NOP"), Vec::new()),
        (StepError::FinalStackFalsy, script("0"), Vec::new()),
        (
            StepError::NeedsTransactionContext,
            script("1 1 OP_CHECKSIG"),
            vec![one(), one()],
        ),
        (
            StepError::MultisigCountInvalid,
            script("21 OP_CHECKMULTISIG"),
            Vec::new(),
        ),
    ];
    for expected in StepError::iter() {
        if expected == StepError::ArithmeticOverflow {
            continue;
        }
        let hit = covered.iter().any(|(error, _, _)| *error == expected);
        assert!(hit, "no fixture covers {expected:?}");
    }
    for (expected, bytes, initial) in covered {
        let report = trace(&bytes, initial);
        assert_eq!(
            report.verdict,
            Verdict::Failed { error: expected },
            "fixture for {expected:?} produced a different class"
        );
    }
}

/// Randomized: arbitrary scripts (the byte-exact generator) never panic,
/// produce steps in script order, and finish with one of the three
/// verdicts.
#[rstest]
#[trace]
fn randomized_trace_never_panics(random_seed: u64) {
    use crate::test_util::{random_bytes, random_range, random_script, rng_from};
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let script = random_script(&mut rng);
        let count = random_range(&mut rng, 0..5usize);
        let mut initial: Vec<Vec<u8>> = Vec::new();
        for _ in 0..count {
            let len = random_range(&mut rng, 0..30usize);
            initial.push(random_bytes(&mut rng, len));
        }
        let report = trace(&script, initial);
        assert!(report.steps.len() <= MAX_STEPS);
        let mut last_pc = 0usize;
        for step in &report.steps {
            assert!(step.pc >= last_pc);
            assert!(step.pc < script.len().max(1));
            last_pc = step.pc;
        }
        if let Verdict::Completed { final_stack } = report.verdict {
            // Consensus stack bound holds at completion.
            assert!(!final_stack.is_empty());
            assert!(final_stack.len() <= 1000);
        }
    }
}

/// Randomized determinism: the trace is a pure function of its inputs.
#[rstest]
#[trace]
fn randomized_trace_is_pure(random_seed: u64) {
    use crate::test_util::{random_bytes, random_script, rng_from};
    let mut rng = rng_from(random_seed);
    let script = random_script(&mut rng);
    let initial = random_bytes(&mut rng, 4);
    let first = trace(&script, vec![initial.clone()]);
    let second = trace(&script, vec![initial]);
    assert_eq!(first, second);
}
