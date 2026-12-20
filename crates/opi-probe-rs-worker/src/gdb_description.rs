//! GDB target description and memory map of attached core for opi-hub GDB

use opi_protocol::{GdbRegister, GdbRegisterSource, WorkerReply};
use probe_rs::{CoreRegisters, CoreType, InstructionSet, RegisterId};
use probe_rs_gdb::RegisterSource;

pub(crate) use probe_rs_gdb::gdb_memory_map;

/// GDB target description built by the fork GDB library
pub(crate) struct TargetDescription(probe_rs_gdb::TargetDescription);

pub(crate) fn build_target_description(
    regs: &CoreRegisters,
    core_type: CoreType,
    isa: InstructionSet,
) -> TargetDescription {
    TargetDescription(probe_rs_gdb::build_target_description(regs, core_type, isa))
}

impl TargetDescription {
    /// Worker reply (target XML, memory map, registers by core name)
    pub(crate) fn into_reply(
        self,
        registers: &CoreRegisters,
        memory_map_xml: String,
    ) -> WorkerReply {
        let name_of = |id: RegisterId| {
            registers
                .all_registers()
                .find(|register| register.id() == id)
                .map(|register| register.name().to_owned())
        };
        let target_xml = self.0.target_xml();
        let registers = self
            .0
            .registers()
            .iter()
            .map(|reg| {
                let source = match reg.source() {
                    RegisterSource::SingleRegister(id) => name_of(id)
                        .map_or(GdbRegisterSource::Unavailable, |name| {
                            GdbRegisterSource::Single { name }
                        }),
                    RegisterSource::TwoWordRegister { low, high } => {
                        match (name_of(low), name_of(high)) {
                            (Some(low), Some(high)) => GdbRegisterSource::TwoWord { low, high },
                            _ => GdbRegisterSource::Unavailable,
                        }
                    }
                    RegisterSource::Unavailable => GdbRegisterSource::Unavailable,
                };
                GdbRegister {
                    bits: u32::try_from(reg.size()).unwrap_or(u32::MAX),
                    source,
                }
            })
            .collect();
        WorkerReply::TargetDescription {
            target_xml,
            memory_map_xml,
            registers,
        }
    }
}
