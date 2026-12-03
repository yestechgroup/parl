//! Implementation-neutral core of the PostgreSQL Authorization Research Lab: the world model,
//! capabilities, the reference oracle, scenarios, generators and result records.

pub mod capability;
pub mod fixtures;
pub mod generate;
pub mod ids;
pub mod model;
pub mod oracle;
pub mod result;
pub mod scenario;

pub use capability::{Capability, CapabilityEntry, Support};
pub use model::*;
pub use oracle::{Oracle, Precedence};
pub use scenario::{Category, Scenario, Step};
