//! Typed views of what the switch tells about itself.
//!
//! Values that are missing, or that cannot be understood, are `None`, so that one of them does not hide the
//! others. Not all of the switch's answers were seen on the real device.

mod log;
mod macs;
mod neighbors;
mod ports;
mod sfp;
mod stp;
mod system;

pub(crate) use log::CLOCK_IS_SET;
pub use log::{LogEntry, LogKind};
pub use macs::MacEntry;
pub use neighbors::{Group, Igmp, IgmpVlan, Neighbor};
pub use ports::{Counters, Direction, LoopState, PortStatus, Wide};
pub use sfp::Sfp;
pub use stp::{Bpdus, RootBridge, SpanningTree, StpPort, root_of};
pub use system::{Board, Load, SystemInfo};

use std::collections::BTreeMap;

use serde_json::Value;

use crate::area::Area;
use crate::client::Switch;
use crate::error::{Error, Result};
use crate::port::PortId;

/// The entries of a list that the switch tells, as far as they can be understood.
fn entries<T>(value: &Value, parse: impl Fn(&Value) -> Option<T>) -> Vec<T> {
    let list = value.as_array().map_or(&[][..], Vec::as_slice);
    list.iter().filter_map(parse).collect()
}

impl Switch {
    /// Reads the model, firmware and uptime.
    ///
    /// If it is known that the uptime went along with the clock when that was set, this is the real one.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn system(&mut self) -> Result<SystemInfo> {
        let mut system = SystemInfo::parse(&self.read_value(Area::Status).await?);
        system.uptime_s = system.uptime_s.map(|shown| self.real_uptime(shown));
        Ok(system)
    }

    /// Reads the CPU and memory load.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn load(&mut self) -> Result<Load> {
        Ok(Load::parse(&self.read_value(Area::Load).await?))
    }

    /// Reads what hardware the switch has.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn board(&mut self) -> Result<Board> {
        Ok(Board::parse(&self.read_value(Area::Board).await?))
    }

    /// Reads the state of the ports.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn ports(&mut self) -> Result<Vec<PortStatus>> {
        let value = self.read_value(Area::Ports).await?;
        Ok(entries(&value, PortStatus::parse))
    }

    /// Reads the counters of the ports.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn counters(&mut self) -> Result<Vec<Counters>> {
        let value = self.read_value(Area::Counters).await?;
        Ok(entries(&value, Counters::parse))
    }

    /// Reads which addresses were seen on which ports.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn mac_table(&mut self) -> Result<Vec<MacEntry>> {
        let value = self.read_value(Area::Mac).await?;
        Ok(MacEntry::parse_all(&value))
    }

    /// Reads the state of spanning tree.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn spanning_tree(&mut self) -> Result<SpanningTree> {
        Ok(SpanningTree::parse(&self.read_value(Area::Stp).await?))
    }

    /// Reads the spanning tree state of the ports, in whichever mode the switch is.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or when spanning tree is off.
    pub async fn stp_ports(&mut self) -> Result<Vec<StpPort>> {
        let value = match self.read_value(Area::Rstp).await {
            // It is in MSTP mode.
            Err(Error::Unavailable { code: 2715, .. }) => self.read_value(Area::Cist).await?,
            other => other?,
        };
        Ok(entries(&value, StpPort::parse))
    }

    /// Reads whether loopback detection found loops.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn loops(&mut self) -> Result<Vec<LoopState>> {
        let value = self.read_value(Area::Loops).await?;
        Ok(LoopState::parse_all(&value))
    }

    /// Reads the readings of a fiber module. `None` if the switch says that there is no module.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read or does not tell about modules, or when the port is not a fiber port.
    pub async fn sfp(&mut self, port: u8) -> Result<Option<Sfp>> {
        Ok(Sfp::parse(&self.read_sfp(port).await?))
    }

    /// Reads the readings of all fiber modules.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn sfps(&mut self) -> Result<BTreeMap<PortId, Option<Sfp>>> {
        let ports = self.system().await?.fiber_ports();
        let mut modules = BTreeMap::new();
        for port in ports {
            if let Some(number) = port.physical() {
                modules.insert(port, self.sfp(number).await?);
            }
        }
        Ok(modules)
    }

    /// Reads who listens to which multicast groups.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn igmp(&mut self) -> Result<Igmp> {
        Ok(Igmp::parse(&self.read_value(Area::Igmp).await?))
    }

    /// Reads what the neighbors tell with LLDP.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn lldp_neighbors(&mut self) -> Result<Vec<Neighbor>> {
        let value = self.read_value(Area::LldpNeighbors).await?;
        Ok(entries(&value, Neighbor::parse))
    }

    /// Reads the switch's log.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn log(&mut self, kind: LogKind) -> Result<Vec<LogEntry>> {
        let value = self.read_value(kind.area()).await?;
        Ok(entries(&value, LogEntry::parse))
    }
}
