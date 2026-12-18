//! Koduck 3 : navigation par silos d'isolation maximale.
//!
//! Modules à interfaces étroites : `policy` (profils, bilan), `identity` (tirage),
//! `engines` (pilotes), `isolation` (ns / vm), `net` (route, relais, sortie),
//! `risk` (score), `audit` (journal). `silo` est le seul à les connaître tous.

pub mod audit;
pub mod config;
pub mod engines;
pub mod identity;
pub mod isolation;
pub mod net;
pub mod paths;
pub mod policy;
pub mod risk;
pub mod silo;
pub mod types;
