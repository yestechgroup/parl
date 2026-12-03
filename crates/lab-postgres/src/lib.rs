//! PostgreSQL side of the lab: database lifecycle, the [`Adapter`] trait every implementation
//! is driven through, shared application tables for RLS experiments, and run metadata.

pub mod adapter;
pub mod db;
pub mod metadata;

pub use adapter::{Adapter, Probe};
pub use db::{Lab, sql_literal};
