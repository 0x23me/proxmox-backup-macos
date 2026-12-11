use anyhow::Error;
use serde_json::{Value, json};

use proxmox_notify::{
    Config, Context, Notification, Recipient, Severity,
    api_types::{ENTITY_NAME_SCHEMA, Target, TargetReceiptStatus},
};
use proxmox_router::{
    Permission, Router, RpcEnvironment, SubdirMap, http_bail, http_err, list_subdirs_api_method,
};
use proxmox_schema::api;
use proxmox_sortable_macro::sortable;

use pbs_api_types::{PRIV_SYS_AUDIT, PRIV_SYS_MODIFY};

use crate::server;

#[api(
    protected: true,
    input: {
        properties: {},
    },
    returns: {
        description: "List of all entities which can be used as notification targets.",
        type: Array,
        items: { type: Target },
    },
    access: {
        permission: &Permission::Privilege(&["system", "notifications"], PRIV_SYS_AUDIT, false),
    },
)]
/// List all notification targets.
pub fn list_targets(_param: Value, _rpcenv: &mut dyn RpcEnvironment) -> Result<Vec<Target>, Error> {
    let config = pbs_config::notifications::config(server::notifications::context())?;
    let targets = proxmox_notify::api::get_targets(&config)?;

    Ok(targets)
}

#[api(
    protected: true,
    input: {
        properties: {
            name: {
                schema: ENTITY_NAME_SCHEMA,
            },
        }
    },
    access: {
        permission: &Permission::Privilege(&["system", "notifications"], PRIV_SYS_MODIFY, false),
    },
)]
/// Test a given notification target.
pub fn test_target(name: String, _rpcenv: &mut dyn RpcEnvironment) -> Result<(), Error> {
    let context = server::notifications::context();
    let mut config = pbs_config::notifications::config(context)?;

    test_target_with_config(context, &mut config, &name)
}

fn test_target_with_config(
    context: &Context,
    config: &mut Config,
    name: &str,
) -> Result<(), Error> {
    if !proxmox_notify::api::get_targets(config)?
        .iter()
        .any(|target| target.name == name)
    {
        http_bail!(NOT_FOUND, "target '{name}' does not exist");
    }

    // Testing disabled targets must work too; the modified config is not persisted.
    proxmox_notify::api::set_entity_disabled(config, name, false)?;

    let notification = Notification::template_builder("test", json!({ "target": name }))
        .severity(Severity::Info)
        .recipient(Recipient::Target(name.to_string()))
        .build()?;

    let receipt = proxmox_notify::send(context, config, &notification)?;

    let status = receipt
        .target_receipts()
        .first()
        .ok_or_else(|| {
            http_err!(
                INTERNAL_SERVER_ERROR,
                "target receipt array did not contain expected entry"
            )
        })?
        .status();

    match status {
        TargetReceiptStatus::Delivered => Ok(()),
        TargetReceiptStatus::Error { error_message } => {
            http_bail!(
                INTERNAL_SERVER_ERROR,
                "could not test target: {error_message}"
            )
        }
        TargetReceiptStatus::Disabled => {
            http_bail!(
                INTERNAL_SERVER_ERROR,
                "target '{name}' disabled while sending test notification"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use hyper::StatusCode;
    use proxmox_router::HttpError;

    use super::*;

    #[test]
    fn test_target_rejects_unknown_and_matcher_with_not_found() {
        let context = server::notifications::context();
        let mut config =
            Config::parse_section_config("", "", Some(context.default_config())).unwrap();

        for name in ["nonexistent", "default-matcher"] {
            let err = test_target_with_config(context, &mut config, name).unwrap_err();
            let http_err = err.downcast_ref::<HttpError>().expect("expected HttpError");
            assert_eq!(http_err.code, StatusCode::NOT_FOUND, "target={name}");
        }
    }

    #[test]
    fn test_target_reports_delivery_error_as_internal_server_error() {
        let context = server::notifications::context();
        // A gotify target without its private config entry fails instantiation during send().
        let mut config = Config::parse_section_config(
            "gotify: broken-gotify\n\tserver https://127.0.0.1:1\n",
            "",
            None,
        )
        .unwrap();

        let err = test_target_with_config(context, &mut config, "broken-gotify").unwrap_err();
        let http_err = err.downcast_ref::<HttpError>().expect("expected HttpError");
        assert_eq!(http_err.code, StatusCode::INTERNAL_SERVER_ERROR);
    }
}

#[sortable]
const SUBDIRS: SubdirMap = &sorted!([("test", &TEST_ROUTER),]);
const TEST_ROUTER: Router = Router::new().post(&API_METHOD_TEST_TARGET);
const ITEM_ROUTER: Router = Router::new()
    .get(&list_subdirs_api_method!(SUBDIRS))
    .subdirs(SUBDIRS);

pub const ROUTER: Router = Router::new()
    .get(&API_METHOD_LIST_TARGETS)
    .match_all("name", &ITEM_ROUTER);
