//! Single-step script execution trace over the assembler's opcode model:
//! the script laboratory's debugger (spec section 11).
//!
//! - The machine models Bitcoin's script semantics opcode by opcode over
//!   one stack, one altstack, and a conditional-execution stack, with
//!   typed per-step reports (byte offset, opcode, observed stack sizes)
//!   and a typed verdict: completed with the final stack, failed with one
//!   error class, or truncated at the step bound.
//! - Rule set modeled, each rule traced to its source (Bitcoin Core v26.0
//!   `src/script/interpreter.cpp` unless noted): disabled opcodes always
//!   fail, even unexecuted (CVE-2010-5137 guard); undefined opcodes fail
//!   when executed, and OP_VERIF/OP_VERNOTIF fail even unexecuted (they
//!   sit inside the `OP_IF..OP_ENDIF` range the interpreter's switch
//!   processes regardless of execution state); a push over 520 bytes
//!   always fails (`MAX_SCRIPT_ELEMENT_SIZE`, consensus.h:26); executed
//!   non-push opcodes count toward 201 (`MAX_OPS_PER_SCRIPT`,
//!   consensus.h:29); combined stack+altstack passes of 1000 fail after
//!   each executed opcode (`MAX_STACK_SIZE`, consensus.h:41); a script
//!   over 10000 bytes fails at entry (`MAX_SCRIPT_SIZE`, consensus.h:38);
//!   boolean truth is Core's `CastToBool` (empty or negative-zero is
//!   false); success is a nonempty stack with a truthy top.
//! - Encoding discipline modeled as the witness-era consensus set (BIP 62
//!   minimal numbers, BIP 141 mandatory minimal data): numeric operands
//!   decode strictly minimal with the 4-byte `CScriptNum` cap and
//!   arithmetic results may exceed 4 bytes (interpreter.cpp's CLTV
//!   comment: results may exceed the operand range). DEVIATION: in
//!   legacy-only validation Core gates minimality behind the policy flag
//!   `SCRIPT_VERIFY_MINIMALDATA`; this trace always enforces it, so
//!   scripts with intentionally nonminimal encodings report
//!   `NonMinimalPush`/`NonMinimalNumber` (they are nonstandard to spend).
//! - DEVIATION BOUNDARY (not a consensus verdict; spec section 7/11):
//!   `OP_CHECKSIG`/`OP_CHECKSIGVERIFY`/`OP_CHECKMULTISIG`/
//!   `OP_CHECKMULTISIGVERIFY`, `OP_CLTV`, and `OP_CSV` need the spending
//!   transaction (signature digests, locktime and sequence checks), which
//!   an offline single-script trace cannot see; they report
//!   `NeedsTransactionContext` after the stack-shape and count checks the
//!   interpreter performs before the transaction-dependent step.
//!   `OP_CHECKSIGADD` is bad-opcode outside tapscript (interpreter.cpp's
//!   sigversion check); tapscript-only rule differences (per-checksig
//!   op-count scope, consensus MINIMALIF, the CHECKMULTISIG ban) are NOT
//!   modeled. Full-script consensus validation would need
//!   `bitcoinconsensus`; see DESIGN.md Dependencies for the evaluation.

use crate::disasm::{ItemPayload, disassemble, is_minimal_push};
use crate::opcode::display_name;
use crate::scriptnum::{self, DEFAULT_MAX_WIDTH};
use bitcoin::Script;
use bitcoin::hashes::{Hash, hash160, ripemd160, sha1, sha256, sha256d};
use bitcoin::opcodes::Opcode;
use thiserror::Error;

/// Consensus: `MAX_SCRIPT_ELEMENT_SIZE` (Core v26.0 consensus.h:26).
const MAX_ELEMENT_SIZE: usize = 520;
/// Consensus: `MAX_OPS_PER_SCRIPT` (Core v26.0 consensus.h:29).
const MAX_OPS: usize = 201;
/// Consensus: `MAX_STACK_SIZE` (Core v26.0 consensus.h:41).
const MAX_STACK_SIZE: usize = 1000;
/// Consensus: `MAX_SCRIPT_SIZE` (Core v26.0 consensus.h:38).
const MAX_SCRIPT_SIZE: usize = 10_000;
/// The trace's own resource bound (spec section 11: bound execution
/// resources): a script reaching this many recorded steps stops with a
/// `Truncated` verdict, which claims nothing about validity.
///
/// 1_000 is a deliberate lab bound: far below the consensus instruction
/// ceiling (10_000 one-byte opcodes), so it only stops pathological
/// scripts, and every step report stays human-scale.
pub const MAX_STEPS: usize = 1_000;

/// The disabled opcode bytes (interpreter.cpp:455-473: OP_CAT 0x7e,
/// OP_SUBSTR 0x7f, OP_LEFT 0x80, OP_RIGHT 0x81, OP_INVERT 0x83,
/// OP_AND 0x84, OP_OR 0x85, OP_XOR 0x86, OP_2MUL 0x8d, OP_2DIV 0x8e,
/// OP_MUL 0x95, OP_DIV 0x96, OP_MOD 0x97, OP_LSHIFT 0x98,
/// OP_RSHIFT 0x99).
const DISABLED_OPCODES: [u8; 15] = [
    0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x8d, 0x8e, 0x95, 0x96, 0x97, 0x98, 0x99,
];

/// One executed-or-parsed instruction of the trace.
///
/// Sizes are the state the instruction OBSERVED (before its own effect),
/// so the failing step of a failed run shows what the failing opcode saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Byte offset of the instruction's first byte in the script.
    pub pc: usize,
    /// Bitcoin Core's name for the opcode (the push form's name for data
    /// pushes), or the raw byte hex for opcodes Core leaves unnamed.
    pub opcode: String,
    /// Main-stack element count when the instruction ran.
    pub stack_size: usize,
    /// Altstack element count when the instruction ran.
    pub altstack_size: usize,
}

/// How the trace ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The script ran to completion: the stack is nonempty with a truthy
    /// top element (Core's `EvalScript` success and `VerifyScript`'s final
    /// `CastToBool`).
    Completed {
        /// Every main-stack element, bottom to top.
        final_stack: Vec<Vec<u8>>,
    },
    /// The step at `steps.last()` failed with the typed class.
    Failed {
        /// The failure class (Core `ScriptError` reduced to the classes
        /// this model can produce).
        error: StepError,
    },
    /// The step bound stopped the trace; no verdict about validity.
    Truncated,
}

/// The full trace: every recorded step plus the ending verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceReport {
    /// One step per parsed instruction, in script order.
    pub steps: Vec<Step>,
    /// How the trace ended.
    pub verdict: Verdict,
}

/// Failure classes of one executed opcode, each traced to the interpreter
/// check it models (Bitcoin Core v26.0 `src/script/interpreter.cpp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error, strum::EnumIter)]
pub enum StepError {
    /// An operand pop found the stack too shallow
    /// (`SCRIPT_ERR_INVALID_STACK_OPERATION`).
    #[error("stack has too few elements for the opcode")]
    StackTooShort,
    /// `OP_FROMALTSTACK` found the altstack empty
    /// (`SCRIPT_ERR_INVALID_ALTSTACK_OPERATION`).
    #[error("altstack is empty")]
    AltStackTooShort,
    /// A push carries more than 520 bytes (`SCRIPT_ERR_PUSH_SIZE`).
    #[error("push exceeds the 520-byte element limit")]
    ElementTooLarge,
    /// More than 201 counted opcodes (`SCRIPT_ERR_OP_COUNT`).
    #[error("opcode count exceeded the 201 limit")]
    OpcodeCountExceeded,
    /// Combined stacks passed 1000 elements after an opcode
    /// (`SCRIPT_ERR_STACK_SIZE`).
    #[error("combined stack size exceeded the 1000 limit")]
    StackSizeExceeded,
    /// An opcode in the disabled set fails always, even unexecuted
    /// (`SCRIPT_ERR_DISABLED_OPCODE`, CVE-2010-5137).
    #[error("disabled opcode (fails even unexecuted)")]
    DisabledOpcode,
    /// An undefined opcode executed, or OP_VERIF/OP_VERNOTIF appeared
    /// (`SCRIPT_ERR_BAD_OPCODE`; those two fail even unexecuted).
    #[error("invalid opcode")]
    InvalidOpcode,
    /// `OP_RETURN` executed (`SCRIPT_ERR_OP_RETURN`).
    #[error("OP_RETURN executed")]
    OpReturn,
    /// `OP_VERIFY` saw a falsy top (`SCRIPT_ERR_VERIFY`).
    #[error("OP_VERIFY failed")]
    VerifyFailed,
    /// `OP_EQUALVERIFY` saw unequal items (`SCRIPT_ERR_EQUALVERIFY`).
    #[error("OP_EQUALVERIFY failed")]
    EqualVerifyFailed,
    /// `OP_NUMEQUALVERIFY` saw unequal numbers
    /// (`SCRIPT_ERR_NUMEQUALVERIFY`).
    #[error("OP_NUMEQUALVERIFY failed")]
    NumEqualVerifyFailed,
    /// A numeric operand is not minimally encoded
    /// (`SCRIPT_ERR_MINIMALDATA` on the number path; BIP 62).
    #[error("non-minimally encoded script number")]
    NonMinimalNumber,
    /// A numeric operand exceeds the 4-byte `CScriptNum` width
    /// (`SCRIPT_ERR_UNKNOWN_ERROR` from the CScriptNum constructor).
    #[error("script number exceeds the 4-byte operand width")]
    NumberTooWide,
    /// An executed push is not minimally encoded
    /// (`SCRIPT_ERR_MINIMALDATA` on the push path; `CheckMinimalPush`).
    #[error("non-minimal push encoding")]
    NonMinimalPush,
    /// The script exceeds the 10000-byte consensus limit
    /// (`SCRIPT_ERR_SCRIPT_SIZE`).
    #[error("script exceeds the 10000-byte limit")]
    ScriptTooLarge,
    /// `OP_ELSE`/`OP_ENDIF` without `OP_IF`, or `OP_IF` without `OP_ENDIF`
    /// (`SCRIPT_ERR_UNBALANCED_CONDITIONAL`).
    #[error("unbalanced conditional execution")]
    UnbalancedConditional,
    /// A push's data runs past the script end (the interpreter's `GetOp`
    /// failure, `SCRIPT_ERR_BAD_OPCODE`).
    #[error("push data runs past the script end")]
    MalformedPush,
    /// The script ended with an empty stack
    /// (`SCRIPT_ERR_EVAL_FALSE_NO_RESULT`).
    #[error("script ended with an empty stack")]
    FinalStackEmpty,
    /// The script ended with a falsy top element
    /// (`SCRIPT_ERR_EVAL_FALSE`).
    #[error("script ended with a false top element")]
    FinalStackFalsy,
    /// The opcode needs the spending transaction (signature digests,
    /// `OP_CLTV`/`OP_CSV` locktime and sequence checks), which an offline
    /// single-script trace cannot see.
    #[error("opcode needs the spending transaction; the offline trace cannot execute it")]
    NeedsTransactionContext,
    /// `OP_CHECKMULTISIG` key or signature count out of range
    /// (`SCRIPT_ERR_PUBKEY_COUNT`/`SCRIPT_ERR_SIG_COUNT`).
    #[error("multisig key or signature count out of range")]
    MultisigCountInvalid,
    /// Integer arithmetic overflowed i64 (Core's CScriptNum throws
    /// `scriptnum_overflow_error`, caught as `SCRIPT_ERR_UNKNOWN_ERROR`).
    #[error("script number arithmetic overflow")]
    ArithmeticOverflow,
}

/// The machine state, private to the trace.
struct Machine {
    stack: Vec<Vec<u8>>,
    altstack: Vec<Vec<u8>>,
    /// The `vfExec` stack: one entry per open `OP_IF`/`OP_NOTIF`.
    conditions: Vec<bool>,
    opcount: usize,
    steps: Vec<Step>,
}

/// Traces one script's execution over `initial_stack` (the scriptSig's
/// pushes, or the args a witness stack places before the script).
///
/// Element-size checks do not apply to the initial stack: those elements
/// come from an already-evaluated scriptSig (Core's `EvalScript` checks
/// pushes, not the stack it is handed).
pub fn trace(script: &Script, initial_stack: Vec<Vec<u8>>) -> TraceReport {
    // Entry check (interpreter.cpp:427, non-witness script size limit).
    if script.len() > MAX_SCRIPT_SIZE {
        return TraceReport {
            steps: Vec::new(),
            verdict: Verdict::Failed {
                error: StepError::ScriptTooLarge,
            },
        };
    }
    let mut machine = Machine {
        stack: initial_stack,
        altstack: Vec::new(),
        conditions: Vec::new(),
        opcount: 0,
        steps: Vec::new(),
    };
    for item in disassemble(script) {
        // The trace's own resource bound (spec section 11).
        if machine.steps.len() >= MAX_STEPS {
            return TraceReport {
                steps: machine.steps,
                verdict: Verdict::Truncated,
            };
        }
        // The step records the state the instruction observes, so a failed
        // run's last step shows what the failing opcode saw.
        machine.record(item.offset, item.opcode());
        let outcome = match item.payload {
            ItemPayload::Truncated { opcode: _ } => Err(StepError::MalformedPush),
            ItemPayload::Push { opcode: _, data } => {
                machine.exec_push(data, is_minimal_push(item.opcode().to_u8(), data))
            }
            ItemPayload::Opcode(op) => machine.exec_opcode(op.to_u8()),
        };
        if let Err(error) = outcome {
            return TraceReport {
                steps: machine.steps,
                verdict: Verdict::Failed { error },
            };
        }
    }
    machine.finish()
}

impl Machine {
    /// Records one step: the observed (pre-effect) state.
    fn record(&mut self, pc: usize, form: Opcode) {
        let opcode = step_opcode_name(form);
        self.steps.push(Step {
            pc,
            opcode,
            stack_size: self.stack.len(),
            altstack_size: self.altstack.len(),
        });
    }

    /// The end-of-script verdict (interpreter.cpp:1230 and the final
    /// `CastToBool`).
    fn finish(self) -> TraceReport {
        let verdict = if !self.conditions.is_empty() {
            Verdict::Failed {
                error: StepError::UnbalancedConditional,
            }
        } else {
            match self.stack.last() {
                None => Verdict::Failed {
                    error: StepError::FinalStackEmpty,
                },
                Some(top) if !cast_to_bool(top) => Verdict::Failed {
                    error: StepError::FinalStackFalsy,
                },
                Some(_) => Verdict::Completed {
                    final_stack: self.stack,
                },
            }
        };
        TraceReport {
            steps: self.steps,
            verdict,
        }
    }

    /// A data push: element size always checked (interpreter.cpp:446);
    /// minimal encoding and the push itself only when executed
    /// (interpreter.cpp:479-484).
    fn exec_push(&mut self, data: &[u8], minimal: bool) -> Result<(), StepError> {
        if data.len() > MAX_ELEMENT_SIZE {
            return Err(StepError::ElementTooLarge);
        }
        if self.executing() {
            if !minimal {
                return Err(StepError::NonMinimalPush);
            }
            self.stack.push(data.to_vec());
            self.check_stack_bound()?;
        }
        Ok(())
    }

    /// Whether the instruction executes: every open conditional is true
    /// (Core's `fExec = vfExec.all_true()`, interpreter.cpp:439).
    fn executing(&self) -> bool {
        self.conditions.iter().all(|run| *run)
    }

    /// Combined stack bound after each executed opcode
    /// (interpreter.cpp:1221).
    fn check_stack_bound(&self) -> Result<(), StepError> {
        if self.stack.len() + self.altstack.len() > MAX_STACK_SIZE {
            return Err(StepError::StackSizeExceeded);
        }
        Ok(())
    }

    /// Strict minimal script-number decode of a numeric operand (Core
    /// `CScriptNum(b, fRequireMinimal)` at the given width cap).
    fn decode_number(&self, bytes: &[u8], max_width: usize) -> Result<i64, StepError> {
        scriptnum::decode(bytes, max_width, true).map_err(|error| match error {
            crate::ScriptNumError::NonMinimal => StepError::NonMinimalNumber,
            crate::ScriptNumError::TooWide {
                width: _,
                max_width: _,
            }
            | crate::ScriptNumError::WidthCapTooLarge {
                requested: _,
                max: _,
            } => StepError::NumberTooWide,
        })
    }

    /// Strict 4-byte minimal script-number decode of a numeric operand
    /// (Core `CScriptNum(b, fRequireMinimal)`).
    fn number(&self, bytes: &[u8]) -> Result<i64, StepError> {
        self.decode_number(bytes, DEFAULT_MAX_WIDTH)
    }

    /// Minimal script-number encode of a result. Results may exceed the
    /// 4-byte operand range (interpreter.cpp's CLTV comment), so the width
    /// cap is the crate's maximum; only i64 overflow is an error.
    fn encode_result(value: i64) -> Result<Vec<u8>, StepError> {
        scriptnum::encode(value, crate::MAX_SUPPORTED_WIDTH)
            .map_err(|_| StepError::ArithmeticOverflow)
    }

    /// One non-push opcode under the modeled rule set.
    fn exec_opcode(&mut self, byte: u8) -> Result<(), StepError> {
        // Counted opcodes: everything above OP_16 counts even unexecuted;
        // OP_RESERVED does not (interpreter.cpp:449-453).
        if byte > 0x60 {
            self.opcount += 1;
            if self.opcount > MAX_OPS {
                return Err(StepError::OpcodeCountExceeded);
            }
        }
        // Disabled opcodes fail always (interpreter.cpp:455-473).
        if DISABLED_OPCODES.contains(&byte) {
            return Err(StepError::DisabledOpcode);
        }
        match byte {
            // OP_IF / OP_NOTIF (interpreter.cpp:603-635): consumed only
            // when the enclosing branch executes.
            0x63 | 0x64 => {
                let mut value = false;
                if self.executing() {
                    let top = match self.stack.last() {
                        Some(top) => top,
                        None => return Err(StepError::UnbalancedConditional),
                    };
                    value = cast_to_bool(top);
                    if byte == 0x64 {
                        value = !value;
                    }
                    self.stack.pop();
                }
                self.conditions.push(value);
                Ok(())
            }
            // OP_ELSE (interpreter.cpp:637-643).
            0x67 => match self.conditions.last_mut() {
                Some(top) => {
                    *top = !*top;
                    Ok(())
                }
                None => Err(StepError::UnbalancedConditional),
            },
            // OP_ENDIF (interpreter.cpp:645-651).
            0x68 => match self.conditions.pop() {
                Some(_) => Ok(()),
                None => Err(StepError::UnbalancedConditional),
            },
            // OP_VERIF / OP_VERNOTIF sit inside the OP_IF..OP_ENDIF range
            // the switch processes unexecuted, and fall to the default
            // arm: bad opcode even unexecuted (interpreter.cpp:487, 603).
            0x65 | 0x66 => Err(StepError::InvalidOpcode),
            _ => {
                if !self.executing() {
                    return Ok(());
                }
                self.exec_executed(byte)
            }
        }
    }

    /// An executed, non-conditional opcode.
    fn exec_executed(&mut self, byte: u8) -> Result<(), StepError> {
        match byte {
            // OP_1NEGATE and OP_1..OP_16 (interpreter.cpp:494-510).
            0x4f => self.push_number(-1),
            0x51..=0x60 => self.push_number(i64::from(byte) - i64::from(0x50)),
            // OP_NOP and the NOP1..NOP10 family: no-ops (DISCOURAGE_
            // UPGRADABLE_NOPS is policy, not consensus).
            0x61 | 0xb0 | 0xb3 | 0xb4 | 0xb5 | 0xb6 | 0xb7 | 0xb8 | 0xb9 => Ok(()),
            // OP_VERIFY (interpreter.cpp:652-664).
            0x69 => {
                let truthy = match self.stack.last() {
                    Some(top) => cast_to_bool(top),
                    None => return Err(StepError::StackTooShort),
                };
                if truthy {
                    self.stack.pop();
                    Ok(())
                } else {
                    Err(StepError::VerifyFailed)
                }
            }
            // OP_RETURN (interpreter.cpp:666-670).
            0x6a => Err(StepError::OpReturn),
            // OP_TOALTSTACK (interpreter.cpp:675-683).
            0x6b => {
                let top = match self.stack.pop() {
                    Some(top) => top,
                    None => return Err(StepError::StackTooShort),
                };
                self.altstack.push(top);
                Ok(())
            }
            // OP_FROMALTSTACK (interpreter.cpp:684-692).
            0x6c => {
                let top = match self.altstack.pop() {
                    Some(top) => top,
                    None => return Err(StepError::AltStackTooShort),
                };
                self.stack.push(top);
                self.check_stack_bound()
            }
            // OP_2DROP (interpreter.cpp:695-701).
            0x6d => self.pop_n(2).map(|_| ()),
            // OP_2DUP (interpreter.cpp:703-712).
            0x6e => {
                let popped = self.pop_n(2)?;
                self.stack.extend(popped.iter().cloned());
                self.stack.extend(popped);
                self.check_stack_bound()
            }
            // OP_3DUP (interpreter.cpp:714-725).
            0x6f => {
                let popped = self.pop_n(3)?;
                for _ in 0..2 {
                    self.stack.extend(popped.iter().cloned());
                }
                self.check_stack_bound()
            }
            // OP_2OVER (interpreter.cpp:727-737).
            0x70 => {
                if self.stack.len() < 4 {
                    return Err(StepError::StackTooShort);
                }
                let under = self.stack[self.stack.len() - 4..self.stack.len() - 2].to_vec();
                self.stack.extend(under);
                self.check_stack_bound()
            }
            // OP_2ROT (interpreter.cpp:739-749).
            0x71 => {
                if self.stack.len() < 6 {
                    return Err(StepError::StackTooShort);
                }
                let pair = self.stack[self.stack.len() - 6..self.stack.len() - 4].to_vec();
                self.stack.drain(self.stack.len() - 6..self.stack.len() - 4);
                self.stack.extend(pair);
                Ok(())
            }
            // OP_2SWAP (interpreter.cpp:751-760).
            0x72 => {
                if self.stack.len() < 4 {
                    return Err(StepError::StackTooShort);
                }
                let last = self.stack.len();
                self.stack.swap(last - 4, last - 2);
                self.stack.swap(last - 3, last - 1);
                Ok(())
            }
            // OP_IFDUP (interpreter.cpp:762-771).
            0x73 => {
                let truthy = match self.stack.last() {
                    Some(top) => cast_to_bool(top),
                    None => return Err(StepError::StackTooShort),
                };
                if truthy {
                    let top = self.stack.last().expect("checked above").clone();
                    self.stack.push(top);
                    self.check_stack_bound()?;
                }
                Ok(())
            }
            // OP_DEPTH (interpreter.cpp:773-778): the size BEFORE pushing.
            0x74 => {
                let size =
                    i64::try_from(self.stack.len()).map_err(|_| StepError::ArithmeticOverflow)?;
                self.push_number(size)
            }
            // OP_DROP (interpreter.cpp:780-786).
            0x75 => self.pop_n(1).map(|_| ()),
            // OP_DUP (interpreter.cpp:788-796).
            0x76 => {
                let top = match self.stack.last() {
                    Some(top) => top.clone(),
                    None => return Err(StepError::StackTooShort),
                };
                self.stack.push(top);
                self.check_stack_bound()
            }
            // OP_NIP (interpreter.cpp:798-805).
            0x77 => {
                if self.stack.len() < 2 {
                    return Err(StepError::StackTooShort);
                }
                self.stack.remove(self.stack.len() - 2);
                Ok(())
            }
            // OP_OVER (interpreter.cpp:807-814).
            0x78 => {
                if self.stack.len() < 2 {
                    return Err(StepError::StackTooShort);
                }
                let under = self.stack[self.stack.len() - 2].clone();
                self.stack.push(under);
                self.check_stack_bound()
            }
            // OP_PICK / OP_ROLL (interpreter.cpp:828-846).
            0x79 | 0x7a => {
                let n = match self.stack.last() {
                    Some(top) => self.number(top)?,
                    None => return Err(StepError::StackTooShort),
                };
                self.stack.pop();
                if n < 0 {
                    return Err(StepError::StackTooShort);
                }
                let n = usize::try_from(n).expect("n checked non-negative above");
                if n >= self.stack.len() {
                    return Err(StepError::StackTooShort);
                }
                // Both end with the item on top; PICK copies, ROLL moves.
                let position = self.stack.len() - 1 - n;
                let item = if byte == 0x79 {
                    self.stack[position].clone()
                } else {
                    self.stack.remove(position)
                };
                self.stack.push(item);
                self.check_stack_bound()
            }
            // OP_ROT (interpreter.cpp:848-856).
            0x7b => {
                if self.stack.len() < 3 {
                    return Err(StepError::StackTooShort);
                }
                let last = self.stack.len();
                self.stack.swap(last - 3, last - 2);
                self.stack.swap(last - 2, last - 1);
                Ok(())
            }
            // OP_SWAP (interpreter.cpp:858-865).
            0x7c => {
                if self.stack.len() < 2 {
                    return Err(StepError::StackTooShort);
                }
                let last = self.stack.len();
                self.stack.swap(last - 2, last - 1);
                Ok(())
            }
            // OP_TUCK (interpreter.cpp:867-874).
            0x7d => {
                if self.stack.len() < 2 {
                    return Err(StepError::StackTooShort);
                }
                let top = self.stack.last().expect("checked above").clone();
                self.stack.insert(self.stack.len() - 2, top);
                self.check_stack_bound()
            }
            // OP_EQUAL / OP_EQUALVERIFY (interpreter.cpp:877-902): byte
            // equality, never numeric.
            0x87 | 0x88 => {
                if self.stack.len() < 2 {
                    return Err(StepError::StackTooShort);
                }
                let second = self.stack.pop().expect("checked above");
                let first = self.stack.pop().expect("checked above");
                let equal = first == second;
                self.stack.push(bool_element(equal));
                if byte == 0x88 {
                    if equal {
                        self.stack.pop();
                        Ok(())
                    } else {
                        Err(StepError::EqualVerifyFailed)
                    }
                } else {
                    self.check_stack_bound()
                }
            }
            // OP_SIZE (interpreter.cpp:886-894 in the stack-ops block).
            0x82 => {
                let size = match self.stack.last() {
                    Some(top) => {
                        i64::try_from(top.len()).map_err(|_| StepError::ArithmeticOverflow)?
                    }
                    None => return Err(StepError::StackTooShort),
                };
                self.push_number(size)
            }
            // OP_1ADD / OP_1SUB / OP_NEGATE / OP_ABS / OP_NOT /
            // OP_0NOTEQUAL (interpreter.cpp:905-933).
            0x8b | 0x8c | 0x8f | 0x90 | 0x91 | 0x92 => {
                let value = match self.stack.last() {
                    Some(top) => self.number(top)?,
                    None => return Err(StepError::StackTooShort),
                };
                self.stack.pop();
                let result = match byte {
                    0x8b => value.checked_add(1),
                    0x8c => value.checked_sub(1),
                    0x8f => value.checked_neg(),
                    0x90 => value.checked_abs(),
                    0x91 => Some(i64::from(value == 0)),
                    _ => Some(i64::from(value != 0)),
                };
                match result {
                    Some(result) => self.push_number(result),
                    None => Err(StepError::ArithmeticOverflow),
                }
            }
            // OP_ADD .. OP_MAX two-operand numerics
            // (interpreter.cpp:936-995).
            0x93 | 0x94 | 0x9a | 0x9b | 0x9c | 0x9d | 0x9e | 0x9f | 0xa0 | 0xa1 | 0xa2 | 0xa3
            | 0xa4 => {
                if self.stack.len() < 2 {
                    return Err(StepError::StackTooShort);
                }
                let second = self.stack.pop().expect("checked above");
                let first = self.stack.pop().expect("checked above");
                let left = self.number(&first)?;
                let right = self.number(&second)?;
                let result = match byte {
                    0x93 => left.checked_add(right),
                    0x94 => left.checked_sub(right),
                    0x9a => Some(i64::from(left != 0 && right != 0)),
                    0x9b => Some(i64::from(left != 0 || right != 0)),
                    0x9c => Some(i64::from(left == right)),
                    0x9d => Some(i64::from(left == right)),
                    0x9e => Some(i64::from(left != right)),
                    0x9f => Some(i64::from(left < right)),
                    0xa0 => Some(i64::from(left > right)),
                    0xa1 => Some(i64::from(left <= right)),
                    0xa2 => Some(i64::from(left >= right)),
                    0xa3 => Some(if left < right { left } else { right }),
                    _ => Some(if left > right { left } else { right }),
                };
                match result {
                    Some(result) => self.push_number(result),
                    None => Err(StepError::ArithmeticOverflow),
                }?;
                // OP_NUMEQUALVERIFY (interpreter.cpp:972-981): the verify
                // step over the just-pushed verdict.
                if byte == 0x9d {
                    let truthy = cast_to_bool(self.stack.last().expect("pushed above"));
                    if truthy {
                        self.stack.pop();
                        return Ok(());
                    }
                    return Err(StepError::NumEqualVerifyFailed);
                }
                Ok(())
            }
            // OP_WITHIN (interpreter.cpp:1001-1015): min <= x < max.
            0xa5 => {
                if self.stack.len() < 3 {
                    return Err(StepError::StackTooShort);
                }
                let max_bytes = self.stack.pop().expect("checked above");
                let min_bytes = self.stack.pop().expect("checked above");
                let x_bytes = self.stack.pop().expect("checked above");
                let max = self.number(&max_bytes)?;
                let min = self.number(&min_bytes)?;
                let x = self.number(&x_bytes)?;
                let within = min <= x && x < max;
                self.stack.push(bool_element(within));
                self.check_stack_bound()
            }
            // Hash family (interpreter.cpp:1018-1041).
            0xa6 => {
                self.replace_top_with(|top| ripemd160::Hash::hash(top).to_byte_array().to_vec())
            }
            0xa7 => self.replace_top_with(|top| sha1::Hash::hash(top).to_byte_array().to_vec()),
            0xa8 => self.replace_top_with(|top| sha256::Hash::hash(top).to_byte_array().to_vec()),
            0xa9 => self.replace_top_with(|top| hash160::Hash::hash(top).to_byte_array().to_vec()),
            0xaa => self.replace_top_with(|top| sha256d::Hash::hash(top).to_byte_array().to_vec()),
            // OP_CODESEPARATOR (interpreter.cpp:1043-1051): changes the
            // sighash start position only; no signature is checked in the
            // offline trace, so it is a recorded no-op.
            0xab => Ok(()),
            // OP_CHECKSIG / OP_CHECKSIGVERIFY (interpreter.cpp:1053-1086).
            0xac | 0xad => {
                if self.stack.len() < 2 {
                    return Err(StepError::StackTooShort);
                }
                Err(StepError::NeedsTransactionContext)
            }
            // OP_CHECKSIGADD outside tapscript (interpreter.cpp:1088-1091).
            0xba => Err(StepError::InvalidOpcode),
            // OP_CLTV / OP_CSV (interpreter.cpp:514-597): the number
            // decodes at the CLTV/CSV 5-byte width, then the transaction
            // check this trace cannot perform.
            0xb1 | 0xb2 => {
                let top = match self.stack.last() {
                    Some(top) => top.clone(),
                    None => return Err(StepError::StackTooShort),
                };
                // Core decodes the locktime argument at 5 bytes
                // (interpreter.cpp:574, 596).
                self.decode_number(&top, 5)?;
                Err(StepError::NeedsTransactionContext)
            }
            // OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY
            // (interpreter.cpp:1108-1220): shape and counts first, then the
            // signature work the offline trace cannot do.
            0xae | 0xaf => {
                let nkeys = match self.stack.last() {
                    Some(top) => self.number(top)?,
                    None => return Err(StepError::StackTooShort),
                };
                if !(0..=20).contains(&nkeys) {
                    return Err(StepError::MultisigCountInvalid);
                }
                self.opcount += usize::try_from(nkeys).unwrap_or(usize::MAX);
                if self.opcount > MAX_OPS {
                    return Err(StepError::OpcodeCountExceeded);
                }
                let depth =
                    i64::try_from(self.stack.len()).map_err(|_| StepError::ArithmeticOverflow)?;
                if depth < nkeys + 2 {
                    return Err(StepError::StackTooShort);
                }
                let keys = usize::try_from(nkeys).expect("0..=20 checked above");
                let nsigs = self.number(&self.stack[self.stack.len() - keys - 2])?;
                if nsigs < 0 || nsigs > nkeys {
                    return Err(StepError::MultisigCountInvalid);
                }
                if depth < nkeys + nsigs + 3 {
                    return Err(StepError::StackTooShort);
                }
                Err(StepError::NeedsTransactionContext)
            }
            // OP_RESERVED and OP_VER: bad opcode when executed
            // (interpreter.cpp's default arm). The op-count note at 449
            // marks them uncounted above.
            0x50 | 0x62 => Err(StepError::InvalidOpcode),
            // OP_RESERVED1/OP_RESERVED2: same default arm when executed.
            0x89 | 0x8a => Err(StepError::InvalidOpcode),
            _ => Err(StepError::InvalidOpcode),
        }
    }

    /// Pops `n` elements, bottom-first order preserved in the result.
    fn pop_n(&mut self, n: usize) -> Result<Vec<Vec<u8>>, StepError> {
        if self.stack.len() < n {
            return Err(StepError::StackTooShort);
        }
        Ok(self.stack.split_off(self.stack.len() - n))
    }

    /// Encodes and pushes a script number.
    fn push_number(&mut self, value: i64) -> Result<(), StepError> {
        let encoded = Self::encode_result(value)?;
        self.stack.push(encoded);
        self.check_stack_bound()
    }

    /// Replaces the top element with the mapped bytes.
    fn replace_top_with(&mut self, map: impl FnOnce(&[u8]) -> Vec<u8>) -> Result<(), StepError> {
        let top = match self.stack.last_mut() {
            Some(top) => top,
            None => return Err(StepError::StackTooShort),
        };
        *top = map(top);
        self.check_stack_bound()
    }
}

/// The verdict element: `vchTrue` = [1], `vchFalse` = [] (Core
/// interpreter.cpp globals).
fn bool_element(value: bool) -> Vec<u8> {
    if value { vec![1] } else { Vec::new() }
}

/// Core's `CastToBool` (interpreter.cpp:35-44): any nonzero byte is true,
/// except a lone trailing 0x80 (negative zero).
fn cast_to_bool(bytes: &[u8]) -> bool {
    for (position, byte) in bytes.iter().enumerate() {
        if *byte != 0 {
            let is_last = position == bytes.len() - 1;
            let negative_zero = is_last && *byte == 0x80;
            return !negative_zero;
        }
    }
    false
}

/// The step report's opcode name: Core's asm spelling for named opcodes,
/// the push form's name for data pushes, the raw byte for unnamed
/// opcodes.
fn step_opcode_name(form: Opcode) -> String {
    let byte = form.to_u8();
    if byte <= 0x4e {
        return form.to_string();
    }
    match display_name(byte) {
        Some(name) => name.into_owned(),
        None => format!("{byte:#04x}"),
    }
}

#[cfg(test)]
mod tests;
