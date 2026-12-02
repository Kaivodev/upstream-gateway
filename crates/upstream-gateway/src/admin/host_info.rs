use crate::{Gateway, Mode, VerifiedCaller, api::*, egress};
use plugin_host::abi::{INTERFACES, v4::Limits};
use plugin_package::{ABI, ABI_RC, Enabled, MANIFEST_BYTES, Registry, Risk, Tier};
use tonic::Status;

fn limits() -> HostLimits {
    HostLimits {
        requests_per_operation: Limits::REQUESTS as u32,
        steps_per_operation: Limits::STEPS as u32,
        request_body_bytes: Limits::BODY_BYTES as u32,
        response_body_bytes: Limits::BODY_BYTES as u32,
        response_header_bytes: egress::HEAD_LIMIT as u32,
        request_timeout_ms: Limits::REQUEST_TIMEOUT.as_millis() as u32,
        operation_timeout_ms: Limits::OPERATION_TIMEOUT.as_millis() as u32,
        manifest_bytes: MANIFEST_BYTES as u32,
        component_bytes: Limits::COMPONENT_BYTES as u32,
        url_bytes: Limits::URL_BYTES as u32,
        step_io_bytes: Limits::STEP_IO_BYTES as u32,
        callback_query_bytes: Limits::CALLBACK_QUERY_BYTES as u32,
        callback_body_bytes: Limits::CALLBACK_BODY_BYTES as u32,
        resource_classes: Limits::CLASSES
            .into_iter()
            .map(|(name, fuel, wall)| ResourceClassLimits {
                name: name.into(),
                fuel_per_step: fuel,
                step_wall_ms: wall.as_millis() as u32,
                memory_bytes: Limits::MEMORY_BYTES as u64,
            })
            .collect(),
    }
}

fn capabilities() -> Vec<HostCapability> {
    let registry = Registry::host();
    // S3h-b adds configuration for the enabled list.
    let enabled = Enabled::default_for(registry);
    registry
        .capabilities()
        .values()
        .map(|c| HostCapability {
            name: c.name.clone(),
            tier: match c.tier {
                Tier::Implemented => "implemented",
                Tier::Stub => "stub",
                Tier::Reserved => "reserved",
            }
            .into(),
            risk: match c.risk {
                Risk::R0 => "R0",
                Risk::R1 => "R1",
                Risk::R2 => "R2",
                Risk::R3 => "R3",
            }
            .into(),
            reviewed: c.cleared(),
            enabled: enabled.contains(&c.name),
        })
        .collect()
}

impl Gateway {
    pub async fn get_host_info(
        &self,
        caller: VerifiedCaller,
        _: GetHostInfoRequest,
    ) -> Result<GetHostInfoResponse, Status> {
        self.authorize(&caller, false)?;
        Ok(GetHostInfoResponse {
            gateway_version: env!("CARGO_PKG_VERSION").into(),
            role: self.0.role.name().into(),
            mode: match self.0.mode {
                Mode::Production => "production",
                Mode::Development { .. } => "development",
            }
            .into(),
            abi_versions: vec![3, ABI],
            abi_rc: Some(ABI_RC),
            interfaces: INTERFACES.into_iter().map(str::to_owned).collect(),
            capabilities: capabilities(),
            limits: Some(limits()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both generations pass these gateway checks, so the reported v4 limits must equal them.
    #[test]
    fn shared_gateway_limits_equal_the_v4_host() {
        assert_eq!(
            crate::business::CALLBACK_QUERY_BYTES,
            Limits::CALLBACK_QUERY_BYTES
        );
        assert_eq!(
            crate::business::CALLBACK_BODY_BYTES,
            Limits::CALLBACK_BODY_BYTES
        );
        assert_eq!(egress::BODY_LIMIT, Limits::BODY_BYTES);
        assert_eq!(crate::admin::COMPONENT_BYTES, Limits::COMPONENT_BYTES);
    }
}
