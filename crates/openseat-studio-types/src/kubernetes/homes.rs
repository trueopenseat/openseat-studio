//! The home claims of allocated mode, as the launcher finds them and the
//! cleanup of deleted users judges them (HOME-02, HOME-04).

use super::quantity::Quantity;
use crate::id::UserId;

/// One home claim of this installation in a session namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeClaim {
    /// Its name.
    pub name: String,
    /// The user of its label. Whether they were deleted, the store says.
    pub user: UserId,
    /// The volume behind it, once it has one. The cleanup keeps this name,
    /// because nothing on the volume says whose it was.
    pub volume: Option<String>,
    /// What it has.
    pub capacity: Option<Quantity>,
    /// The pods that name it, whatever their state.
    pub pods: Vec<String>,
    /// Whether it was deleted and something still holds it.
    pub is_terminating: bool,
}

/// What the store keeps of the home claim that a person got on a backend, so
/// that a claim which is gone is missed and not made anew.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptHome {
    /// The uid of the claim in the cluster.
    pub claim: String,
    /// Its volume, once it had one.
    pub volume: Option<String>,
}

/// What became of a volume that a removed claim left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeState {
    /// The cluster says that it is not there.
    Gone,
    /// It is still there.
    Present,
    /// The server may not look.
    NotPermitted,
}
