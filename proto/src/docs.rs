use serde::{Deserialize, Serialize};

/// Identifies what one command documents, independent of any one client's
/// invocation syntax: one per config-tree node or field (its `#[cli(topic)]`,
/// see `crate::cli`), per sugar word, and per non-edit request. Purely
/// client-local mechanics (a shell's own navigation commands) have no `Topic`.
/// The text lives in `nos-config` (`Request::Describe`), for the CLI's
/// audience — the schema's doc comments are the REST API's.
macro_rules! topics {
    ($($(#[$m:meta])* $v:ident,)*) => {
        /// Identifies what one command documents; see the macro's docs above.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        /// Identifies what one command documents.
        pub enum Topic {
            $($(#[$m])* $v,)*
        }

        impl Topic {
            /// Every topic, in declaration order.
            pub const ALL: &'static [Topic] = &[$(Topic::$v),*];
        }
    };
}

topics! {
    /// `Request::Get`
    ShowRunningConfig,
    /// `Request::Save`
    Save,
    /// `Request::OpenTransaction`
    OpenTransaction,
    /// `Request::GetTransaction`
    GetTransaction,
    /// `Request::CommitTransaction`
    CommitTransaction,
    /// `Request::DiscardTransaction`
    DiscardTransaction,
    /// `Request::DiffTransaction`
    DiffTransaction,
    /// `Config.hostname`
    Hostname,
    /// `Config.users`
    User,
    /// `User.password`
    UserPassword,
    /// `User.role`
    UserRole,
    /// `Config.lldp`
    Lldp,
    /// `LldpSettings.tx_interval_secs`
    LldpTxInterval,
    /// `LldpSettings.tx_hold`
    LldpTxHold,
    /// `LldpSettings.management_addresses`
    LldpManagementAddress,
    /// `LldpSettings.system_description`
    LldpSystemDescription,
    /// `Config.admin`
    Admin,
    /// `Admin.keys`
    AdminKey,
    /// `AdminKey.secret`
    AdminKeySecret,
    /// `Config.logging`
    Logging,
    /// `LoggingSettings.syslog`
    LoggingSyslog,
    /// `SyslogServer.address`
    SyslogAddress,
    /// `SyslogServer.port`
    SyslogPort,
    /// `SyslogServer.transport`
    SyslogTransport,
    /// `SyslogServer.routing_table`
    SyslogRoutingTable,
    /// `SyslogServer.level`
    SyslogLevel,
    /// `SyslogServer.facility`
    SyslogFacility,
    /// `SyslogServer.tls`
    SyslogTls,
    /// `SyslogTls.trust_anchor`
    SyslogTlsTrustAnchor,
    /// `SyslogTls.fingerprint`
    SyslogTlsFingerprint,
    /// `SyslogTls.server_name`
    SyslogTlsServerName,
    /// `SyslogTls.allow_tls12`
    SyslogTlsAllowTls12,
    /// `Config.bgp_instances`
    BgpInstance,
    /// `BgpInstance.asn`
    BgpInstanceAsn,
    /// `BgpInstance.router_id`
    BgpInstanceRouterId,
    /// `BgpInstance.cluster_id`
    BgpInstanceClusterId,
    /// `BgpInstance.peer_groups`
    BgpPeerGroup,
    /// `BgpPeerGroup.remote_as`
    BgpPeerGroupRemoteAs,
    /// `BgpPeerGroup.source_address`
    BgpPeerGroupSourceAddress,
    /// `BgpPeerGroup.address_families`
    BgpPeerGroupAddressFamily,
    /// `BgpPeerGroup.hold_time`
    BgpPeerGroupHoldTime,
    /// `BgpPeerGroup.keepalive_interval`
    BgpPeerGroupKeepaliveInterval,
    /// `BgpPeerGroup.connect_retry_time`
    BgpPeerGroupConnectRetryTime,
    /// `BgpPeerGroup.mrai`
    BgpPeerGroupMrai,
    /// `BgpPeerGroup.max_hops`
    BgpPeerGroupMaxHops,
    /// `BgpPeerGroup.damping`
    BgpPeerGroupDamping,
    /// `BgpPeerGroup.auth`
    BgpPeerGroupAuth,
    /// `md5-password` sugar on `BgpPeerGroup.auth`
    BgpPeerGroupMd5Password,
    /// `ao-key` sugar on `BgpPeerGroup.auth`
    BgpPeerGroupAoKey,
    /// `BgpPeerGroup.next_hop`
    BgpPeerGroupNextHop,
    /// `BgpPeerGroup.route_reflector_client`
    BgpPeerGroupRouteReflectorClient,
    /// `BgpPeerGroup.route_server_client`
    BgpPeerGroupRouteServerClient,
    /// `BgpPeerGroup.import_policy`
    BgpPeerGroupImportPolicy,
    /// `BgpPeerGroup.export_policy`
    BgpPeerGroupExportPolicy,
    /// `BgpPeerGroup.evpn_import_policy`
    BgpPeerGroupEvpnImportPolicy,
    /// `BgpPeerGroup.evpn_export_policy`
    BgpPeerGroupEvpnExportPolicy,
    /// `BgpPeerGroup.enforce_first_as`
    BgpPeerGroupEnforceFirstAs,
    /// `BgpPeerGroup.flowspec_validation`
    BgpPeerGroupFlowspecValidation,
    /// `BgpPeerGroup.flowspec_import_policy`
    BgpPeerGroupFlowspecImportPolicy,
    /// `BgpPeerGroup.flowspec_export_policy`
    BgpPeerGroupFlowspecExportPolicy,
    /// `BgpPeerGroup.shutdown`
    BgpPeerGroupShutdown,
    /// `BgpInstance.peers`
    BgpPeer,
    /// `BgpPeer.shutdown`
    BgpPeerShutdown,
    /// `Config.routing_tables`
    RoutingTable,
    /// `RoutingTable.bgp_instance`
    RoutingTableBgpInstance,
    /// `RoutingTable.static_routing_instance`
    RoutingTableStaticRoutingInstance,
    /// `RoutingTable.ospf_instance`
    RoutingTableOspfInstance,
    /// `RoutingTable.ospfv3_instance`
    RoutingTableOspfv3Instance,
    /// `RoutingTable.redistribute`
    RoutingTableRedistribute,
    /// `RoutingTable.rest_api`
    RoutingTableRestApi,
    /// `RoutingTable.ssh_server`
    RoutingTableSshServer,
    /// `RoutingTable.evpn`
    RoutingTableEvpn,
    /// `RoutingTableEvpn.l3_vni`
    RoutingTableEvpnL3Vni,
    /// `RoutingTableEvpn.rd`
    RoutingTableEvpnRd,
    /// `RoutingTableEvpn.route_targets_import`/`route_targets_export`
    RoutingTableEvpnRouteTarget,
    /// `RoutingTableEvpn.vtep_source`
    RoutingTableEvpnVtepSource,
    /// `RoutingTableEvpn.bgp_instance`
    RoutingTableEvpnBgpInstance,
    /// `RoutingTable.vpn`
    RoutingTableVpn,
    /// `RoutingTableVpn.rd`
    RoutingTableVpnRd,
    /// `RoutingTableVpn.route_targets_import`/`route_targets_export`
    RoutingTableVpnRouteTarget,
    /// `RoutingTableVpn.bgp_instance`
    RoutingTableVpnBgpInstance,
    /// `RoutingTableVpn.label`
    RoutingTableVpnLabel,
    /// `RoutingTableVpn.site_of_origin`
    RoutingTableVpnSiteOfOrigin,
    /// `RoutingTableVpn.srv6_locator`
    RoutingTableVpnSrv6Locator,
    /// `RoutingTable.srv6_locators`
    RoutingTableSrv6Locator,
    /// `Srv6Locator.end_x`
    RoutingTableSrv6EndX,
    /// `Srv6Locator.behavior`
    RoutingTableSrv6LocatorBehavior,
    /// `Srv6Locator.algorithm`
    RoutingTableSrv6LocatorAlgorithm,
    /// `Srv6EndX.function`
    RoutingTableSrv6EndXFunction,
    /// `RoutingTable.distance`
    RoutingTableDistance,
    /// Every `RoutingTableDistance` field
    RoutingTableDistanceValue,
    /// `Config.static_routing_instances`
    StaticRoutingInstance,
    /// `StaticRoutingInstance.routes`
    StaticRoute,
    /// `StaticRoute.distance`
    StaticRouteDistance,
    /// `StaticRoute.tag`
    StaticRouteTag,
    /// `StaticRoute.interface`
    StaticRouteInterface,
    /// `StaticRoute.blackhole`
    StaticRouteBlackhole,
    /// `StaticRoute.next_hops`
    StaticRouteNextHops,
    /// `Config.interfaces`
    Interface,
    /// `Interface.addresses` (also a subinterface's)
    InterfaceAddress,
    /// `Interface.routing_table` (also a subinterface's)
    InterfaceRoutingTable,
    /// `Interface.ospf_profile` (also a subinterface's and a broadcast domain's)
    InterfaceOspfProfile,
    /// `Interface.ospfv3_profiles` (also a subinterface's and a broadcast domain's)
    InterfaceOspfv3Profile,
    /// `Subinterface.bfd_unsolicited`
    InterfaceBfdUnsolicited,
    /// `Interface.switching_profile` (also a port aggregate's)
    InterfaceSwitchingProfile,
    /// `Interface.port_aggregate`
    InterfacePortAggregate,
    /// `Interface.mtu` (also a port aggregate's)
    InterfaceMtu,
    /// `Subinterface.mtu`
    SubinterfaceMtu,
    /// `Interface.lldp_transmit`
    InterfaceLldpTransmit,
    /// `Interface.mpls_input`
    InterfaceMplsInput,
    /// `Interface.l3` (also a subinterface's)
    InterfaceL3,
    /// `L3Settings.ipv4_forwarding`
    InterfaceL3Ipv4Forwarding,
    /// `L3Settings.ipv6_forwarding`
    InterfaceL3Ipv6Forwarding,
    /// `L3Settings.accept_ra`
    InterfaceL3AcceptRa,
    /// `L3Settings.proxy_arp`
    InterfaceL3ProxyArp,
    /// `L3Settings.send_redirects`
    InterfaceL3SendRedirects,
/// `L3Settings.urpf`
InterfaceL3Urpf,
    /// `Interface.lldp_receive`
    InterfaceLldpReceive,
    /// `Interface.lldp_destination`
    InterfaceLldpDestination,
    /// `Interface.subinterfaces` (also a port aggregate's)
    Subinterface,
    /// `Config.broadcast_domains`
    BroadcastDomain,
    /// `BroadcastDomain.addresses`
    BroadcastDomainAddress,
    /// `BroadcastDomain.routing_table`
    BroadcastDomainRoutingTable,
    /// `BroadcastDomain.vni`
    BroadcastDomainVni,
    /// `BroadcastDomain.rd`
    BroadcastDomainRd,
    /// `BroadcastDomain.route_targets_import`/`route_targets_export`
    BroadcastDomainRouteTarget,
    /// `BroadcastDomain.vtep_source`
    BroadcastDomainVtepSource,
    /// `BroadcastDomain.mac_redistribute`
    BroadcastDomainMacRedistribute,
    /// `BroadcastDomain.arp_redistribute`
    BroadcastDomainArpRedistribute,
    /// `BroadcastDomain.connected_redistribute`
    BroadcastDomainConnectedRedistribute,
    /// `BroadcastDomain.neigh_suppress`
    BroadcastDomainNeighSuppress,
    /// `BroadcastDomain.igmp_snooping`
    BroadcastDomainIgmpSnooping,
    /// `BroadcastDomain.mld_snooping`
    BroadcastDomainMldSnooping,
    /// `BroadcastDomain.multicast_querier`
    BroadcastDomainMulticastQuerier,
    /// `BroadcastDomain.igmp_version`
    BroadcastDomainIgmpVersion,
    /// `BroadcastDomain.mld_version`
    BroadcastDomainMldVersion,
    /// `BroadcastDomain.leave_sync_delta`
    BroadcastDomainLeaveSyncDelta,
    /// `BroadcastDomain.max_remote_macs`
    BroadcastDomainMaxRemoteMacs,
    /// `Config.switching_profiles`
    SwitchingProfile,
    /// `SwitchingProfile.members`
    SwitchingProfileMember,
    /// `Config.port_aggregates`
    PortAggregate,
    /// `PortAggregate.mode`
    PortAggregateMode,
    /// `PortAggregate.lacp_rate`
    PortAggregateLacpRate,
    /// `PortAggregate.esi`
    PortAggregateEsi,
    /// `PortAggregate.lacp_system_id`
    PortAggregateLacpSystemId,
    /// `PortAggregate.redundancy_mode`
    PortAggregateRedundancyMode,
    /// `PortAggregate.df_algorithm`
    PortAggregateDfAlgorithm,
    /// `PortAggregate.df_preference`
    PortAggregateDfPreference,
    /// `Config.ospf_instances`
    OspfInstance,
    /// `OspfInstance.router_id`
    OspfInstanceRouterId,
    /// `OspfInstance.graceful_restart_grace_period`
    OspfInstanceGracefulRestart,
    /// `OspfInstance.max_lsa`
    OspfInstanceMaxLsa,
    /// `OspfInstance.reference_bandwidth`
    OspfInstanceReferenceBandwidth,
    /// `OspfInstance.graceful_restart_helper_max_grace_period`
    OspfInstanceGracefulRestartHelperMaxGracePeriod,
    /// `OspfInstance.prefix_suppression`
    OspfInstancePrefixSuppression,
    /// `OspfInstance.max_metric_on_startup`
    OspfInstanceMaxMetricOnStartup,
    /// `OspfInstance.max_metric_on_shutdown`
    OspfInstanceMaxMetricOnShutdown,
    /// `OspfInstance.max_metric_administrative`
    OspfInstanceMaxMetricAdministrative,
    /// `OspfInstance.host_router`
    OspfInstanceHostRouter,
    /// `OspfInstance.traffic_engineering`
    OspfInstanceTrafficEngineering,
    /// `OspfInstance.segment_routing`
    OspfInstanceSegmentRouting,
    /// `SegmentRouting.enabled`
    OspfInstanceSegmentRoutingEnabled,
    /// `SegmentRouting.srgb_start`
    OspfInstanceSegmentRoutingSrgbStart,
    /// `SegmentRouting.srgb_range`
    OspfInstanceSegmentRoutingSrgbRange,
    /// `SegmentRouting.prefix_sids`
    OspfInstanceSegmentRoutingPrefixSid,
    /// `OspfPrefixSid.index`
    OspfPrefixSidIndex,
    /// `OspfPrefixSid.no_php`
    OspfPrefixSidNoPhp,
    /// `OspfPrefixSid.explicit_null`
    OspfPrefixSidExplicitNull,
    /// `OspfInstance.remote_lfa`
    OspfInstanceRemoteLfa,
    /// `OspfInstance.ti_lfa`
    OspfInstanceTiLfa,
    /// `SegmentRouting.flex_algorithms`
    OspfInstanceFlexAlgorithm,
    /// `FlexAlgorithm.metric_type`
    OspfFlexAlgorithmMetricType,
    /// `FlexAlgorithm.priority`
    OspfFlexAlgorithmPriority,
    /// `FlexAlgorithm.exclude_admin_groups`
    OspfFlexAlgorithmExclude,
    /// `FlexAlgorithm.include_any_admin_groups`
    OspfFlexAlgorithmIncludeAny,
    /// `FlexAlgorithm.include_all_admin_groups`
    OspfFlexAlgorithmIncludeAll,
    /// `FlexAlgorithm.advertise_definition`
    OspfFlexAlgorithmAdvertise,
    /// `OspfPrefixSid.flex_sids`
    OspfPrefixSidFlex,
    /// `OspfFlexSid.index`
    OspfFlexSidIndex,
    /// `OspfProfile.admin_groups`
    OspfProfileAdminGroups,
    /// `OspfProfile.te_metric`
    OspfProfileTeMetric,
    /// `OspfProfile.delay`
    OspfProfileDelay,
    /// `OspfInstance.spf_throttle`
    OspfInstanceSpfThrottle,
    /// `SpfThrottle.initial_ms`
    OspfInstanceSpfThrottleInitial,
    /// `SpfThrottle.short_ms`
    OspfInstanceSpfThrottleShort,
    /// `SpfThrottle.long_ms`
    OspfInstanceSpfThrottleLong,
    /// `SpfThrottle.holddown_ms`
    OspfInstanceSpfThrottleHolddown,
    /// `SpfThrottle.time_to_learn_ms`
    OspfInstanceSpfThrottleTimeToLearn,
    /// `OspfInstance.areas`
    OspfArea,
    /// `OspfArea.profiles`
    OspfProfile,
    /// `OspfProfile.hello_interval` (also `OSPFv3`'s)
    OspfProfileHelloInterval,
    /// `OspfProfile.dead_interval` (also `OSPFv3`'s)
    OspfProfileDeadInterval,
    /// `OspfProfile.cost` (also `OSPFv3`'s)
    OspfProfileCost,
    /// `OspfProfile.priority` (also `OSPFv3`'s)
    OspfProfilePriority,
    /// `OspfProfile.mtu` (also `OSPFv3`'s)
    OspfProfileMtu,
    /// `OspfProfile.mtu_ignore` (also `OSPFv3`'s)
    OspfProfileMtuIgnore,
    /// `OspfProfile.lls`
    OspfProfileLls,
    /// `OspfProfile.oob_resync`
    OspfProfileOobResync,
    /// `OspfProfile.restart_signal_only`
    OspfProfileRestartSignalOnly,
    /// `OspfProfile.passive`
    OspfProfilePassive,
    /// `OspfProfile.network_type` (also `OSPFv3`'s)
    OspfProfileNetworkType,
    /// `OspfProfile.extended_sequence_numbers`
    OspfProfileExtendedSequenceNumbers,
    /// `OspfProfile.auth`
    OspfProfileAuth,
    /// `simple-password` sugar on `OspfProfile.auth`
    OspfProfileSimplePassword,
    /// `crypto-key` sugar on `OspfProfile.auth`
    OspfProfileCryptoKey,
    /// `Config.ospfv3_instances`
    Ospfv3Instance,
    /// `Ospfv3Instance.router_id`
    Ospfv3InstanceRouterId,
    /// `Ospfv3Instance.segment_routing`
    Ospfv3InstanceSegmentRouting,
    /// `Ospfv3SegmentRouting.prefix_sids`
    Ospfv3InstanceSegmentRoutingPrefixSid,
    /// `Ospfv3Instance.extended_lsa`
    Ospfv3InstanceExtendedLsa,
    /// `Ospfv3Instance.extended_lsa_sparse`
    Ospfv3InstanceExtendedLsaSparse,
    /// `Ospfv3Instance.graceful_restart_grace_period`
    Ospfv3InstanceGracefulRestart,
    /// `Ospfv3Instance.reference_bandwidth`
    Ospfv3InstanceReferenceBandwidth,
    /// `Ospfv3Instance.max_lsa`
    Ospfv3InstanceMaxLsa,
    /// `Ospfv3Instance.address_family`
    Ospfv3InstanceAddressFamily,
    /// `Ospfv3Instance.graceful_restart_helper_max_grace_period`
    Ospfv3InstanceGracefulRestartHelperMaxGracePeriod,
    /// `Ospfv3Instance.max_metric_on_startup`
    Ospfv3InstanceMaxMetricOnStartup,
    /// `Ospfv3Instance.max_metric_on_shutdown`
    Ospfv3InstanceMaxMetricOnShutdown,
    /// `Ospfv3Instance.max_metric_administrative`
    Ospfv3InstanceMaxMetricAdministrative,
    /// `Ospfv3Instance.areas`
    Ospfv3Area,
    /// `Ospfv3Area.profiles`
    Ospfv3Profile,
    /// `Ospfv3Profile.auth`
    Ospfv3ProfileAuth,
    /// `crypto-key` sugar on `Ospfv3Profile.auth`
    Ospfv3ProfileCryptoKey,
    /// `Ospfv3Profile.instance_id`
    Ospfv3ProfileInstanceId,
    /// `Config.policy_definitions`
    PolicyDefinition,
    /// `PolicyDefinition.source`
    PolicyDefinitionSource,
    /// `Config.community_aliases`
    CommunityAlias,
    /// `CommunityAlias.value`
    CommunityAliasValue,
    /// `Config.community_groups`
    CommunityGroup,
    /// `CommunityGroup.members`
    CommunityGroupMember,
    /// `Config.prefix_lists`
    PrefixList,
    /// `PrefixList.entries`
    PrefixListEntry,
    /// `Config.as_path_lists`
    AsPathList,
    /// `AsPathList.patterns`
    AsPathListPattern,
    /// `BgpPeerGroup.maximum_prefix` and its per-family words
    BgpPeerGroupMaximumPrefix,
    /// `BgpPrefixLimit.limit`
    BgpPeerGroupMaximumPrefixLimit,
    /// `BgpPrefixLimit.warning_only`
    BgpPeerGroupMaximumPrefixWarningOnly,
    /// `BgpPrefixLimit.restart_interval`
    BgpPeerGroupMaximumPrefixRestartInterval,
    /// `clear bgp <instance> <peer>`
    BgpClearPeer,
    /// `BgpInstance.confederation`
    BgpInstanceConfederation,
    /// `BgpConfederation.identifier`
    BgpInstanceConfederationIdentifier,
    /// `BgpConfederation.peers`
    BgpInstanceConfederationPeer,
    /// `BgpInstance.bmp_stations`
    BgpInstanceBmpStation,
    /// `BmpStation.address`
    BgpInstanceBmpStationAddress,
    /// `BmpStation.port`
    BgpInstanceBmpStationPort,
    /// `BgpInstance.rpki_caches`
    BgpInstanceRpkiCache,
    /// `RpkiCache.port`
    BgpInstanceRpkiCachePort,
    /// `RpkiCache.preference`
    BgpInstanceRpkiCachePreference,
    /// `RpkiCache.auth`
    BgpInstanceRpkiCacheAuth,
    /// `md5-password` sugar on `RpkiCache.auth`
    BgpInstanceRpkiCacheMd5Password,
    /// `ao-key` sugar on `RpkiCache.auth`
    BgpInstanceRpkiCacheAoKey,
    /// `BgpInstance.aggregates`
    BgpInstanceAggregate,
    /// `BgpAggregate.as_set`
    BgpInstanceAggregateAsSet,
    /// `BgpAggregate.summary_only`
    BgpInstanceAggregateSummaryOnly,
    /// `OspfArea.area_type`
    OspfAreaType,
    /// `OspfArea.stub_default_cost`
    OspfAreaStubDefaultCost,
    /// `OspfArea.ranges`
    OspfAreaRange,
    /// `OspfAreaRange.not_advertise`
    OspfAreaRangeAdvertise,
    /// `OspfArea.virtual_links`
    OspfAreaVirtualLink,
    /// `OspfVirtualLink.hello_interval`
    OspfVirtualLinkHelloInterval,
    /// `OspfVirtualLink.dead_interval`
    OspfVirtualLinkDeadInterval,
    /// `OspfVirtualLink.auth`
    OspfVirtualLinkAuth,
    /// `simple-password` sugar on `OspfVirtualLink.auth`
    OspfVirtualLinkSimplePassword,
    /// `crypto-key` sugar on `OspfVirtualLink.auth`
    OspfVirtualLinkCryptoKey,
    /// `OspfArea.nssa_translate_always`
    OspfAreaNssaTranslateAlways,
    /// `OspfArea.nssa_default_originate`
    OspfAreaNssaDefaultOriginate,
    /// `OspfArea.nssa_translator_hold_down`
    OspfAreaNssaTranslatorHoldDown,
    /// `BgpPeerGroup.announce_rpki_state`
    BgpPeerGroupAnnounceRpkiState,
    /// `BgpInstance.maximum_paths`
    BgpInstanceMaximumPaths,
    /// `BgpPeerGroup.route_refresh_stale_time`
    BgpPeerGroupRouteRefreshStaleTime,
    /// `BgpPeerGroup.local_as`
    BgpPeerGroupLocalAs,
    /// `BgpPeerGroup.allowas_in`
    BgpPeerGroupAllowasIn,
    /// `BgpPeerGroup.as_override`
    BgpPeerGroupAsOverride,
    /// `BgpPeerGroup.remove_private_as`
    BgpPeerGroupRemovePrivateAs,
    /// `BgpPeerGroup.default_originate_ipv4`/`_ipv6`
    BgpPeerGroupDefaultOriginate,
    /// `BgpInstance.listen_ranges`
    BgpInstanceListenRange,
    /// `BgpListenRange.peer_group`
    BgpInstanceListenRangePeerGroup,
    /// `BgpInstance.listen_limit`
    BgpInstanceListenLimit,
    /// `BgpInstance.listen_idle`
    BgpInstanceListenIdle,
    /// `BgpInstance.interface_peers`
    BgpInstanceInterfacePeer,
    /// `BgpInterfacePeer.peer_group`
    BgpInstanceInterfacePeerGroup,
    /// `BgpInstance.graceful_restart`
    BgpInstanceGracefulRestart,
    /// `BgpPeerGroup.add_path`
    BgpPeerGroupAddPath,
    /// `BgpPeerGroup.add_path_send_count`
    BgpPeerGroupAddPathSendCount,
    /// `BgpPeerGroup.role`
    BgpPeerGroupRole,
    /// `BgpPeerGroup.strict_mode`
    BgpPeerGroupStrictMode,
    /// `PortAggregate.min_links`
    PortAggregateMinLinks,
    /// `PortAggregate.max_links`
    PortAggregateMaxLinks,
    /// `PortAggregate.bfd`
    PortAggregateBfd,
    /// `PortAggregate.bfd_peer`
    PortAggregateBfdPeer,
    /// `PortAggregate.lacp_system_priority`
    PortAggregateLacpSystemPriority,
    /// `Interface.lacp_port_priority`
    InterfaceLacpPortPriority,
    /// `Interface.lacp_link_number`
    InterfaceLacpLinkNumber,
    /// `Interface.lacp_fallback`
    InterfaceLacpFallback,
    /// `Interface.lacp_fallback_timeout`
    InterfaceLacpFallbackTimeout,
    /// `PortAggregate.lacp_version`
    PortAggregateLacpVersion,
    /// `PortAggregate.lacp_port_algorithm`
    PortAggregateLacpPortAlgorithm,
    /// `PortAggregate.lacp_conversation_map`
    ConversationRange,
    /// `ConversationRange.first`
    ConversationRangeFirst,
    /// `ConversationRange.last`
    ConversationRangeLast,
    /// `ConversationRange.member`
    ConversationRangeMember,
    /// `Interface.lacp_mode`
    InterfaceLacpMode,
    /// `Config.bfd_profiles`
    BfdProfile,
    /// `BfdProfile.min_tx_interval`
    BfdProfileMinTx,
    /// `BfdProfile.min_rx_interval`
    BfdProfileMinRx,
    /// `BfdProfile.detect_multiplier`
    BfdProfileDetectMultiplier,
    /// `BfdProfile.passive`
    BfdProfilePassive,
    /// `BfdProfile.minimum_ttl`
    BfdProfileMinimumTtl,
    /// `BfdProfile.max_hops`
    BfdProfileMaxHops,
    /// `BfdProfile.shutdown`
    BfdProfileShutdown,
    /// `BfdProfile.auth`
    BfdProfileAuth,
    /// `BfdProfile.echo_mode`
    BfdProfileEchoMode,
    /// `BfdProfile.echo_interval`
    BfdProfileEchoInterval,
    /// `BfdProfile.padded_pdu_size`
    BfdProfilePaddedPduSize,
    /// `BfdProfile.mode`
    BfdProfileMode,
    /// `BfdProfile.sbfd_remote_discriminator`
    BfdProfileSbfdRemoteDiscriminator,
    /// `Config.aaa`
    Aaa,
    /// `Aaa.servers`
    AaaRadiusServer,
    /// `Aaa.tacacs_servers`
    AaaTacacsServer,
    /// `TacacsServer.address`
    TacacsAddress,
    /// `TacacsServer.port`
    TacacsPort,
    /// `TacacsServer.routing_table`
    TacacsRoutingTable,
    /// `TacacsServer.key_ref`
    TacacsKeyRef,
    /// `TacacsServer.timeout_secs`
    TacacsTimeout,
    /// `Aaa.login_order`
    AaaLoginOrder,
    /// `Aaa.accounting`
    AaaAccounting,
    /// `RadiusServer.accounting_port`
    RadiusAccountingPort,
    /// `Aaa.role_attribute`
    AaaRoleAttribute,
    /// `RadiusServer.address`
    RadiusAddress,
    /// `RadiusServer.port`
    RadiusPort,
    /// `RadiusServer.routing_table`
    RadiusRoutingTable,
    /// `RadiusServer.secret_ref`
    RadiusSecretRef,
    /// `RadiusServer.timeout_secs`
    RadiusTimeout,
    /// `BgpInstance.mac_mobility`
    BgpInstanceMacMobility,
    /// `RadiusServer.retries`
    RadiusRetries,
    /// `RadiusServer.require_message_authenticator`
    RadiusRequireMessageAuthenticator,
    /// `Config.login_policy`
    LoginPolicy,
    /// `LoginPolicy.max_failures`
    LoginPolicyMaxFailures,
    /// `LoginPolicy.lockout_window_secs`
    LoginPolicyLockoutWindow,
    /// `Config.sbfd_reflector`
    SbfdReflector,
    /// `SbfdReflector.discriminators`
    SbfdReflectorDiscriminator,
    /// `SbfdReflector.allow_from`
    SbfdReflectorAllowFrom,
    /// `SbfdReflector.auth`
    SbfdReflectorAuth,
    /// The `bfd` reference on a peer-group, OSPF/OSPFv3 profile or static route
    BfdReference,
    /// `Config.spanning_tree`
    SpanningTree,
    /// `SpanningTree.mode`
    SpanningTreeMode,
    /// `SpanningTree.priority`
    SpanningTreePriority,
    /// `SpanningTree.hello_time`
    SpanningTreeHelloTime,
    /// `SpanningTree.max_age`
    SpanningTreeMaxAge,
    /// `SpanningTree.forward_delay`
    SpanningTreeForwardDelay,
    /// `SpanningTree.tx_hold_count`
    SpanningTreeTxHoldCount,
    /// `SpanningTree.max_hops`
    SpanningTreeMaxHops,
    /// `SpanningTree.force_version`
    SpanningTreeForceVersion,
    /// `SpanningTree.region`
    SpanningTreeRegion,
    /// `SpanningTree.mst_instances`
    SpanningTreeMstInstance,
    /// `MstInstance.priority`
    SpanningTreeMstInstancePriority,
    /// `Config.stp_port_profiles`
    StpPortProfile,
    /// `StpPortProfile.edge_port`
    StpPortProfileEdgePort,
    /// `StpPortProfile.link_type`
    StpPortProfileLinkType,
    /// `StpPortProfile.cost`
    StpPortProfileCost,
    /// `StpPortProfile.priority`
    StpPortProfilePriority,
    /// `StpPortProfile.bpdu_guard`
    StpPortProfileBpduGuard,
    /// `StpPortProfile.bpdu_guard_recovery`
    StpPortProfileBpduGuardRecovery,
    /// `StpPortProfile.bpdu_filter`
    StpPortProfileBpduFilter,
    /// `StpPortProfile.root_guard`
    StpPortProfileRootGuard,
    /// `StpPortProfile.loop_guard`
    StpPortProfileLoopGuard,
    /// `StpPortProfile.restricted_tcn`
    StpPortProfileRestrictedTcn,
    /// `StpPortProfile.mst_instances`
    StpPortProfileMstInstance,
    /// `StpPortMstInstance.cost`
    StpPortProfileMstInstanceCost,
    /// `StpPortMstInstance.priority`
    StpPortProfileMstInstancePriority,
    /// `Config.acls`
    Acl,
    /// `Acl.default_action`
    AclDefaultAction,
    /// `Acl.rules`
    AclRule,
    /// `AclRule.action`
    AclRuleAction,
    /// `AclRule.protocol`
    AclRuleProtocol,
    /// `AclRule.source`
    AclRuleSource,
    /// `AclRule.destination`
    AclRuleDestination,
    /// `AclRule.source_port`
    AclRuleSourcePort,
    /// `AclRule.destination_port`
    AclRuleDestinationPort,
    /// `AclRule.established`
    AclRuleEstablished,
    /// `AclRule.icmp_type`
    AclRuleIcmpType,
    /// `AclRule.icmp_code`
    AclRuleIcmpCode,
    /// `AclRule.log`
    AclRuleLog,
    /// `AclRule.fragments`
    AclRuleFragments,
    /// `AclRule.dscp`
    AclRuleDscp,
    /// `AclRule.ttl`
    AclRuleTtl,
    /// `AclRule.source_mac`
    AclRuleSourceMac,
    /// `AclRule.destination_mac`
    AclRuleDestinationMac,
    /// `AclRule.ethertype`
    AclRuleEthertype,
    /// `Interface.acl_in`
    InterfaceAclIn,
    /// `Interface.acl_out`
    InterfaceAclOut,
    /// `Interface.stp_port_profile`
    InterfaceStpPortProfile,
    /// `PortAggregate.stp_port_profile`
    PortAggregateStpPortProfile,
    /// `BroadcastDomain.stp_instance`
    BroadcastDomainStpInstance,
    /// `BroadcastDomain.stp_priority`
    BroadcastDomainStpPriority,
    /// `BroadcastDomain.stp_hello_time`
    BroadcastDomainStpHelloTime,
    /// `BroadcastDomain.stp_max_age`
    BroadcastDomainStpMaxAge,
    /// `BroadcastDomain.stp_forward_delay`
    BroadcastDomainStpForwardDelay,
    /// `SwitchingProfileMember.stp_cost`
    SwitchingProfileMemberStpCost,
    /// `SwitchingProfileMember.stp_priority`
    SwitchingProfileMemberStpPriority,
    /// `SwitchingProfileMember.inner_vlans`
    SwitchingProfileMemberInnerVlan,
    /// `AclRule.mirror`
    AclRuleMirror,
    /// `SwitchingProfileMember.isolated`
    SwitchingProfileMemberIsolated,
    /// `Config.mirror_sessions`
    MirrorSession,
    /// `MirrorSession.sources`
    MirrorSessionSource,
    /// `MirrorSource.direction`
    MirrorSessionSourceDirection,
    /// `MirrorSession.destination_interface`
    MirrorSessionDestinationInterface,
    /// `MirrorSession.erspan_source`
    MirrorSessionErspanSource,
    /// `MirrorSession.erspan_destination`
    MirrorSessionErspanDestination,
    /// `MirrorSession.erspan_routing_table`
    MirrorSessionErspanRoutingTable,
    /// `MirrorSession.erspan_id`
    MirrorSessionErspanId,
    /// `MirrorSession.erspan_version`
    MirrorSessionErspanVersion,
    /// `Config.qos_profiles`
    QosProfile,
    /// `QosProfile.trust`
    QosProfileTrust,
    /// `QosProfile.dscp_map`
    QosProfileDscpMap,
    /// `QosDscpMap.class`
    QosProfileDscpMapClass,
    /// `QosProfile.pcp_map`
    QosProfilePcpMap,
    /// `QosPcpMap.class`
    QosProfilePcpMapClass,
    /// `QosProfile.classes`
    QosProfileClass,
    /// `QosClass.scheduler`
    QosProfileClassScheduler,
    /// `QosClass.weight`
    QosProfileClassWeight,
    /// `QosClass.shaper_rate`
    QosProfileClassShaperRate,
    /// `QosClass.shaper_burst`
    QosProfileClassShaperBurst,
    /// `QosProfile.port_shaper_rate`
    QosProfilePortShaperRate,
    /// `QosProfile.port_shaper_burst`
    QosProfilePortShaperBurst,
    /// `QosProfile.remarks`
    QosProfileRemark,
    /// `QosRemark.dscp`
    QosProfileRemarkDscp,
    /// `QosProfile.interfaces`
    QosProfileInterface,
    /// `AclRule.set_class`
    AclRuleSetClass,
    /// `AclRule.rate_limit`
    AclRuleRateLimit,
    /// `AclRule.rate_limit_burst`
    AclRuleRateLimitBurst,
    /// `QosClass.aqm`
    QosProfileClassAqm,
    /// `QosClass.aqm_limit`
    QosProfileClassAqmLimit,
    /// `QosClass.ecn_threshold`
    QosProfileClassEcnThreshold,
    /// `Config.macsec_profiles`
    MacsecProfile,
    /// `MacsecProfile.cak_ref`
    MacsecProfileCakRef,
    /// `MacsecProfile.ckn`
    MacsecProfileCkn,
    /// `MacsecProfile.cipher_suite`
    MacsecProfileCipherSuite,
    /// `MacsecProfile.key_server_priority`
    MacsecProfileKeyServerPriority,
    /// `MacsecProfile.macsec_key_server`
    MacsecProfileKeyServer,
    /// `MacsecProfile.confidentiality_offset`
    MacsecProfileConfidentialityOffset,
    /// `MacsecProfile.replay_window`
    MacsecProfileReplayWindow,
    /// `MacsecProfile.validate`
    MacsecProfileValidate,
    /// `MacsecProfile.include_sci`
    MacsecProfileIncludeSci,
    /// `Interface.macsec`
    InterfaceMacsec,
    /// `MacsecAttach.parent`
    InterfaceMacsecParent,
    /// `MacsecAttach.profile`
    InterfaceMacsecProfile,
    /// `Config.stamp_profiles`
    StampProfile,
    /// `StampProfile.interval`
    StampProfileInterval,
    /// `StampProfile.measurement_interval`
    StampProfileMeasurementInterval,
    /// `StampProfile.advertise_interval`
    StampProfileAdvertiseInterval,
    /// `StampProfile.delay_threshold`
    StampProfileDelayThreshold,
    /// `StampProfile.loss_threshold`
    StampProfileLossThreshold,
    /// `StampProfile.port`
    StampProfilePort,
    /// `StampProfile.dscp`
    StampProfileDscp,
    /// `StampProfile.auth_key` and `StampReflector.auth_key`
    StampAuthKey,
    /// `StampProfile.advertise_threshold`
    StampProfileAdvertiseThreshold,
    /// `StampProfile.advertise_minimum_change`
    StampProfileAdvertiseMinimumChange,
    /// `StampProfile.accelerated_threshold`
    StampProfileAcceleratedThreshold,
    /// `StampProfile.hold_time`
    StampProfileHoldTime,
    /// `Config.stamp_sessions`
    StampSession,
    /// `StampSession.interface`
    StampSessionInterface,
    /// `StampSession.routing_table`
    StampSessionRoutingTable,
    /// `StampSession.destination`
    StampSessionDestination,
    /// `StampSession.profile`
    StampSessionProfile,
    /// `Config.stamp_reflectors`
    StampReflector,
    /// `StampReflector.allow_from`
    StampReflectorAllowFrom,
    /// `StampReflector.port`
    StampReflectorPort,
    /// `OspfProfile.delay_measurement`, and the same field of the other IGP profiles
    IgpProfileDelayMeasurement,
    /// `SwitchingProfile.mac_limit`
    SwitchingProfileMacLimit,
    /// `SwitchingProfile.mac_limit_action`
    SwitchingProfileMacLimitAction,
    /// `SwitchingProfile.storm_broadcast`
    SwitchingProfileStormBroadcast,
    /// `SwitchingProfile.storm_multicast`
    SwitchingProfileStormMulticast,
    /// `SwitchingProfile.storm_burst`
    SwitchingProfileStormBurst,
    /// `SwitchingProfile.storm_action`
    SwitchingProfileStormAction,
    /// `Interface.udld`
    InterfaceUdld,
    /// `Interface.udld_recovery`
    InterfaceUdldRecovery,
    /// `Subinterface.shutdown`
    SubinterfaceShutdown,
    /// `Subinterface.description`
    SubinterfaceDescription,
    /// `Interface.shutdown`
    InterfaceShutdown,
    /// `Interface.description`
    InterfaceDescription,
    /// `PortAggregate.shutdown`
    PortAggregateShutdown,
    /// `PortAggregate.description`
    PortAggregateDescription,
    /// `BroadcastDomain.description`
    BroadcastDomainDescription,
    /// `RoutingTable.description`
    RoutingTableDescription,
    /// `InnerVlan.ethernet_tag`
    SwitchingProfileMemberInnerVlanEthernetTag,
    /// `Interface.flowspec` (also `Subinterface`/`PortAggregate`)
    InterfaceFlowspec,
    /// `BgpPeerGroup.soft_reconfiguration_inbound`
    BgpPeerGroupSoftReconfigurationInbound,
    /// `BgpPeerGroup.graceful_shutdown`
    BgpPeerGroupGracefulShutdown,
    /// `BgpPeerGroup.graceful_shutdown_receive_disabled`
    BgpPeerGroupGracefulShutdownReceiveDisabled,
    /// `BgpPeerGroup.blackhole`
    BgpPeerGroupBlackhole,
    /// `BgpPeerGroup.orf_receive`
    BgpPeerGroupOrfReceive,
    /// `BgpPeerGroup.orf_send`
    BgpPeerGroupOrfSend,
    /// `BmpStation.monitor_loc_rib`
    BgpInstanceBmpStationMonitorLocRib,
    /// `BmpStation.monitor`
    BgpInstanceBmpStationMonitor,
    /// `BmpStation.statistics_interval`
    BgpInstanceBmpStationStatisticsInterval,
    /// `BmpStation.monitor_out`
    BgpInstanceBmpStationMonitorOut,
    /// `Request::ListHistory`
    ShowHistory,
    /// `Request::Rollback`
    Rollback,
    /// `Request::ConfirmCommit`
    ConfirmCommit,
    /// `Request::CancelCommit`
    CancelCommit,
    /// the `show log` command (`GetLogs`/`Tail`)
    ShowLog,
    /// `Request::GetHistoryConfig`
    ShowConfigurationDiff,
    /// `Request::ListExternalUsers`
    ShowAaaUsers,
    /// the `| json` output pipe of `show` commands
    PipeJson,
    /// the `| display set` output pipe of `show config` / `show this`
    DisplaySet,
    /// `TacacsServer.authentication`
    TacacsAuthentication,
    /// `TacacsServer.single_connect`
    TacacsSingleConnect,
    /// the `| jq <expression>` output pipe of `show` commands
    PipeJq,
    /// `Config.lldp_med_profiles`
    LldpMedProfile,
    /// `LldpMedProfile.network_policies`
    LldpMedProfileNetworkPolicy,
    /// `LldpMedNetworkPolicy.vlan`
    LldpMedPolicyVlan,
    /// `LldpMedNetworkPolicy.tagged`
    LldpMedPolicyTagged,
    /// `LldpMedNetworkPolicy.priority`
    LldpMedPolicyPriority,
    /// `LldpMedNetworkPolicy.dscp`
    LldpMedPolicyDscp,
    /// `LldpMedNetworkPolicy.unknown`
    LldpMedPolicyUnknown,
    /// `LldpMedProfile.poe`
    LldpMedProfilePoe,
    /// `LldpMedPoe.source`
    LldpMedPoeSource,
    /// `LldpMedPoe.priority`
    LldpMedPoePriority,
    /// `LldpMedPoe.power`
    LldpMedPoePower,
    /// `LldpMedProfile.advertise_always`
    LldpMedProfileAdvertiseAlways,
    /// `Interface.lldp_med_profile`
    InterfaceLldpMedProfile,
    /// `Interface.lldp_location`
    InterfaceLldpLocation,
    /// `LldpLocation.elin`
    LldpLocationElin,
    /// `LldpLocation.civic`
    LldpLocationCivic,
    /// `LldpLocation.coordinate`
    LldpLocationCoordinate,
    /// `LldpCivicAddress.what`
    LldpCivicWhat,
    /// `LldpCivicAddress.country`
    LldpCivicCountry,
    /// `LldpCivicAddress.elements`
    LldpCivicElementList,
    /// `LldpCivicElement.value`
    LldpCivicElementValue,
    /// `LldpCoordinate.latitude`
    LldpCoordinateLatitude,
    /// `LldpCoordinate.latitude_resolution`
    LldpCoordinateLatitudeResolution,
    /// `LldpCoordinate.longitude`
    LldpCoordinateLongitude,
    /// `LldpCoordinate.longitude_resolution`
    LldpCoordinateLongitudeResolution,
    /// `LldpCoordinate.altitude`
    LldpCoordinateAltitude,
    /// `LldpCoordinate.altitude_unit`
    LldpCoordinateAltitudeUnit,
    /// `LldpCoordinate.altitude_resolution`
    LldpCoordinateAltitudeResolution,
    /// `LldpCoordinate.datum`
    LldpCoordinateDatum,
    /// `RaProfile` (RA profile)
    RaProfile,
    /// `RaProfileMaxInterval` (RA profile)
    RaProfileMaxInterval,
    /// `RaProfileMinInterval` (RA profile)
    RaProfileMinInterval,
    /// `RaProfileRouterLifetime` (RA profile)
    RaProfileRouterLifetime,
    /// `RaProfileHopLimit` (RA profile)
    RaProfileHopLimit,
    /// `RaProfileManaged` (RA profile)
    RaProfileManaged,
    /// `RaProfileOtherConfig` (RA profile)
    RaProfileOtherConfig,
    /// `RaProfilePreference` (RA profile)
    RaProfilePreference,
    /// `RaProfileReachableTime` (RA profile)
    RaProfileReachableTime,
    /// `RaProfileRetransTimer` (RA profile)
    RaProfileRetransTimer,
    /// `RaProfileAdvertiseMtu` (RA profile)
    RaProfileAdvertiseMtu,
    /// `RaProfilePrefix` (RA profile)
    RaProfilePrefix,
    /// `RaProfileRdnss` (RA profile)
    RaProfileRdnss,
    /// `RaProfileDnssl` (RA profile)
    RaProfileDnssl,
    /// `RaPrefixOffLink` (RA profile)
    RaPrefixOffLink,
    /// `RaPrefixNoAutonomous` (RA profile)
    RaPrefixNoAutonomous,
    /// `RaPrefixValidLifetime` (RA profile)
    RaPrefixValidLifetime,
    /// `RaPrefixPreferredLifetime` (RA profile)
    RaPrefixPreferredLifetime,
    /// `RaRdnssLifetime` (RA profile)
    RaRdnssLifetime,
    /// `RaDnsslLifetime` (RA profile)
    RaDnsslLifetime,
    /// `InterfaceRaProfile` (RA profile)
    InterfaceRaProfile,
    /// `BfdProfile.demand`
    BfdProfileDemand,
    /// `PortAggregate.esi_auto`
    PortAggregateEsiAuto,
    /// `BgpPeerGroup.send_hold_time`
    BgpPeerGroupSendHoldTime,
    /// the `commit confirmed [minutes]` command (`CommitTransaction`, armed)
    CommitConfirmed,
    /// `Config.ztp`
    Ztp,
    /// `ZtpSettings.disable`
    ZtpDisable,
    /// `ZtpSettings.interfaces`
    ZtpInterfaces,
    /// `Dns`
    Dns,
    /// `DnsServers`
    DnsServers,
    /// `DnsServerRoutingTable`
    DnsServerRoutingTable,
    /// `DnsSearch`
    DnsSearch,
    /// `Timezone`
    Timezone,
    /// `Sflow`
    Sflow,
    /// `SflowCollector`
    SflowCollector,
    /// `SflowCollectorAddress`
    SflowCollectorAddress,
    /// `SflowCollectorPort`
    SflowCollectorPort,
    /// `SflowCollectorRoutingTable`
    SflowCollectorRoutingTable,
    /// `SflowAgentAddress`
    SflowAgentAddress,
    /// `SflowSamplingRate`
    SflowSamplingRate,
    /// `SflowPollingInterval`
    SflowPollingInterval,
    /// `SflowInterface`
    SflowInterface,
    /// `Ntp`
    Ntp,
    /// `NtpServers`
    NtpServers,
    /// `NtpSourceAddress`
    NtpSourceAddress,
    /// `NtpAddress`
    NtpAddress,
    /// `NtpRoutingTable`
    NtpRoutingTable,
    /// `NtpNts`
    NtpNts,
    /// `NtpPrefer`
    NtpPrefer,
    /// `NtpPort`
    NtpPort,
    /// `NtpTls`
    NtpTls,
    /// `NtpTlsCa`
    NtpTlsCa,
    /// `NtpTlsFingerprint`
    NtpTlsFingerprint,
    /// `DhcpRelayProfile`
    DhcpRelayProfile,
    /// `DhcpRelayServers`
    DhcpRelayServers,
    /// `DhcpRelayServerRoutingTable`
    DhcpRelayServerRoutingTable,
    /// `DhcpRelaySourceInterface`
    DhcpRelaySourceInterface,
    /// `DhcpRelayOption82`
    DhcpRelayOption82,
    /// `DhcpRelayOption82Enable`
    DhcpRelayOption82Enable,
    /// `DhcpRelayCircuitId`
    DhcpRelayCircuitId,
    /// `DhcpRelayRemoteId`
    DhcpRelayRemoteId,
    /// `DhcpRelayLinkSelection`
    DhcpRelayLinkSelection,
    /// `DhcpRelayServerIdOverride`
    DhcpRelayServerIdOverride,
    /// `DhcpRelayMaxHops`
    DhcpRelayMaxHops,
    /// `DhcpRelayRateLimit`
    DhcpRelayRateLimit,
    /// `InterfaceDhcpRelay`
    InterfaceDhcpRelay,
    /// `ProbePolicy`
    ProbePolicy,
    /// `ProbePolicyMaxSessions`
    ProbePolicyMaxSessions,
    /// `ProbePolicyMaxCount`
    ProbePolicyMaxCount,
    /// `ProbePolicyMaxSize`
    ProbePolicyMaxSize,
    /// `ProbePolicyMinInterval`
    ProbePolicyMinInterval,
    /// `ProbePolicyMaxDuration`
    ProbePolicyMaxDuration,
    /// `ProbePolicyRate`
    ProbePolicyRate,
    /// `Config.isis_instances`
    IsisInstance,
    /// `IsisInstance.net`
    IsisInstanceNet,
    /// `IsisInstance.is_type`
    IsisInstanceType,
    /// `IsisInstance.hostname`
    IsisInstanceHostname,
    /// `IsisInstance.metric_style`
    IsisInstanceMetricStyle,
    /// `IsisInstance.overload`
    IsisInstanceOverload,
    /// `IsisInstance.leak_level_2_into_level_1`
    IsisInstanceLeak,
    /// `Config.isis_profiles`
    IsisProfile,
    /// `IsisProfile.circuit_type`
    IsisProfileCircuitType,
    /// `IsisProfile.network_type`
    IsisProfileNetworkType,
    /// `IsisProfile.metric_level_1` and `metric_level_2`
    IsisProfileMetric,
    /// `IsisProfile.hello_interval_level_1` and `hello_interval_level_2`
    IsisProfileHelloInterval,
    /// `IsisProfile.hello_multiplier`
    IsisProfileHelloMultiplier,
    /// `IsisProfile.priority_level_1` and `priority_level_2`
    IsisProfilePriority,
    /// `IsisProfile.passive`
    IsisProfilePassive,
    /// `IsisProfile.padding`
    IsisProfilePadding,
    /// `Interface.isis_profile` (also a subinterface's)
    InterfaceIsisProfile,
    /// `RoutingTable.isis_instance`
    RoutingTableIsisInstance,
    /// `IsisInstance.area_authentication`
    IsisInstanceAreaAuthentication,
    /// `IsisInstance.domain_authentication`
    IsisInstanceDomainAuthentication,
    /// `IsisAuth.keys` and the fields of one `IsisAuthKey`
    IsisAuthKey,
    /// `IsisAuth.send_only`
    IsisAuthSendOnly,
    /// `IsisInstance.graceful_restart` and its `mode`
    IsisInstanceGracefulRestart,
    /// `IsisGracefulRestart` timers (`t1`, `t2`, `hold-time`)
    IsisInstanceGracefulRestartTimers,
    /// `IsisInstance.multi_topology_ipv6`
    IsisInstanceMultiTopology,
    /// `IsisInstance.segment_routing`
    IsisInstanceSegmentRouting,
    /// `IsisSegmentRouting.enabled`
    IsisInstanceSegmentRoutingEnabled,
    /// `IsisSegmentRouting.srgb_start` and `srgb_range`
    IsisInstanceSegmentRoutingSrgb,
    /// `IsisSegmentRouting.prefix_sids` and `IsisPrefixSid.index`
    IsisPrefixSid,
    /// `IsisPrefixSid.no_php` and `explicit_null`
    IsisPrefixSidNoPhp,
    /// `IsisInstance.lfa`
    IsisInstanceLfa,
    /// `IsisInstance.remote_lfa`
    IsisInstanceRemoteLfa,
    /// `IsisProfile.hello_authentication`
    IsisProfileHelloAuthentication,
    /// `IsisProfile.bfd`
    IsisProfileBfd,
    /// `IsisProfile.multi_topology_ipv6`
    IsisProfileMultiTopology,
    /// `BgpInstance.maximum_paths_weighted`
    BgpInstanceMaximumPathsWeighted,
    /// `RoutingTable.import_routes`
    RoutingTableImportRoutes,
    /// `AclRule.next_hop`
    AclRuleNextHop,
    /// `AclRule.routing_table`
    AclRuleRoutingTable,
    /// `Config.anycast_gateway_mac` and `BroadcastDomain.anycast_gateway_mac` (#1748)
    AnycastGatewayMac,
    /// `vrrp_groups` on an interface, subinterface or broadcast domain (#1766)
    VrrpGroup,
    /// `VrrpGroup.virtual_addresses`
    VrrpVirtualAddress,
    /// `VrrpGroup.priority`
    VrrpPriority,
    /// `VrrpGroup.preempt` and `preempt_delay`
    VrrpPreempt,
    /// `VrrpGroup.advertisement_interval`
    VrrpAdvertisementInterval,
    /// `VrrpGroup.accept_mode`
    VrrpAcceptMode,
    /// `VrrpGroup.track_interfaces` and `track_bfd`
    VrrpTrack,
    /// `VrrpGroup.shutdown`
    VrrpShutdown,
    /// `RoutingTable.multicast_routing` (#1827)
    RoutingTableMulticastRouting,
    /// `MulticastRouting.enabled`
    MulticastRoutingEnabled,
    /// `MulticastRouting.ssm_ranges`
    MulticastSsmRange,
    /// `MulticastRouting.rp`
    MulticastRp,
    /// `StaticRp.groups` and `RpCandidate.groups`
    MulticastRpGroups,
    /// `StaticRp.override`
    MulticastRpOverride,
    /// `MulticastRouting.rp_candidates`
    MulticastRpCandidate,
    /// `RpCandidate.priority` and `BsrCandidate.priority`
    MulticastCandidatePriority,
    /// `RpCandidate.adv_period`
    MulticastRpAdvPeriod,
    /// `MulticastRouting.bsr_candidates`
    MulticastBsrCandidate,
    /// `BsrCandidate.hash_mask_len`
    MulticastBsrHashMaskLen,
    /// `MulticastRouting.spt_threshold`
    MulticastSptThreshold,
    /// `MulticastRouting.register_suppression`
    MulticastRegisterSuppression,
    /// `MulticastRouting.register_source`
    MulticastRegisterSource,
    /// `Interface`/`Subinterface`/`BroadcastDomain.multicast`
    InterfaceMulticast,
    /// `MulticastInterface.igmp`
    MulticastIgmp,
    /// `MulticastInterface.mld`
    MulticastMld,
    /// `MulticastInterface.igmp_version`
    MulticastIgmpVersion,
    /// `MulticastInterface.mld_version`
    MulticastMldVersion,
    /// `MulticastInterface.query_interval`
    MulticastQueryInterval,
    /// `MulticastInterface.query_response`
    MulticastQueryResponse,
    /// `MulticastInterface.robustness`
    MulticastRobustness,
    /// `MulticastInterface.last_member_query`
    MulticastLastMemberQuery,
    /// `MulticastInterface.ttl_threshold`
    MulticastTtlThreshold,
    /// `MulticastInterface.pim`
    Pim,
    /// `PimInterface.enabled`
    PimEnabled,
    /// `PimInterface.hello_interval`
    PimHelloInterval,
    /// `PimInterface.dr_priority`
    PimDrPriority,
    /// `PimInterface.join_prune_interval`
    PimJoinPruneInterval,
    /// `PimInterface.prune_delay`
    PimPruneDelay,
    /// `BroadcastDomain.oism_sbd` (#1834)
    BroadcastDomainOismSbd,
    /// `BroadcastDomain.oism_pmsi_vni`
    BroadcastDomainOismPmsiVni,
    /// `MulticastRouting.oism`
    MulticastOism,
    /// `Oism.enabled`
    OismEnabled,
    /// `Oism.tenant_router_case`
    OismTenantRouterCase,
    /// `Oism.gateway_bd`
    OismGatewayBd,
    /// `Oism.ipmg`
    OismIpmg,
    /// `Oism.peg`
    OismPeg,
    /// `RoutingTable.gnmi_api` (#1776). Appended.
    RoutingTableGnmiApi,
    /// `srlg` of `OspfProfile`, `Ospfv3Profile` and `IsisProfile` (#2060). Appended.
    IgpProfileSrlg,
    /// `RoutingTable.segment_routing` (#2059). Appended.
    RoutingTableSegmentRouting,
    /// `TableSegmentRouting.segment_lists`
    SrSegmentList,
    /// `SrSegmentList.segments`
    SrSegment,
    /// `SrSegmentList.usid_block_length`
    SrUsidBlockLength,
    /// `SrSegment.prefix`
    SrSegmentPrefix,
    /// `SrSegment.algorithm`
    SrSegmentAlgorithm,
    /// `SrSegment.label`
    SrSegmentLabel,
    /// `SrSegment.sid`
    SrSegmentSid,
    /// `SrSegment.usid`
    SrSegmentUsid,
    /// `TableSegmentRouting.policies`
    SrPolicy,
    /// `SrPolicy.color`
    SrPolicyColor,
    /// `SrPolicy.endpoint`
    SrPolicyEndpoint,
    /// `SrPolicy.binding_sid`
    SrPolicyBindingSid,
    /// `SrPolicy.drop_upon_invalid`
    SrPolicyDropUponInvalid,
    /// `SrPolicy.candidate_paths`
    SrCandidatePath,
    /// `SrCandidatePath.segment_lists`
    SrCandidatePathList,
    /// `SrWeightedList.weight`
    SrCandidatePathWeight,
    /// `SrCandidatePath.algorithm`
    SrCandidatePathAlgorithm,
    /// `TableSegmentRouting.on_demand`
    SrOnDemand,
    /// `SrOnDemand.algorithm`
    SrOnDemandAlgorithm,
    /// `BgpPeerGroup.color_steering`
    BgpPeerGroupColorSteering,
    /// `RpkiCache.tls`
    BgpInstanceRpkiCacheTls,
    /// `RpkiTls.trust_anchor`
    BgpInstanceRpkiCacheTlsTrustAnchor,
    /// `RpkiTls.fingerprint`
    BgpInstanceRpkiCacheTlsFingerprint,
    /// `RpkiTls.server_name`
    BgpInstanceRpkiCacheTlsServerName,
    /// `BgpPeerGroup.aspa_reject_invalid`
    BgpPeerGroupAspaRejectInvalid,
    /// `BgpInstance.link_state_sources`
    BgpInstanceLinkStateSource,
    /// `BgpLinkStateSource.protocol`
    BgpInstanceLinkStateSourceProtocol,
    /// `BgpLinkStateSource.igp_instance`
    BgpInstanceLinkStateSourceInstance,
    /// `BgpLinkStateSource.instance_id`
    BgpInstanceLinkStateSourceInstanceId,
    /// `BgpInstance.link_state_as`
    BgpInstanceLinkStateAs,
    /// `BgpPeerGroup.link_state_receive`
    BgpPeerGroupLinkStateReceive,
    /// `BgpPeerGroup.vpn_next_hop_self`
    BgpPeerGroupVpnNextHopSelf,
    /// `BgpPeerGroup.site_of_origin`
    BgpPeerGroupSiteOfOrigin,
    /// `Config.dhcp_client_profiles`
    DhcpClientProfile,
    /// `DhcpClientProfile.ipv4`
    DhcpClientIpv4,
    /// `DhcpClientProfile.ipv6`
    DhcpClientIpv6,
    /// `DhcpClientProfile.distance`
    DhcpClientDistance,
    /// `DhcpClientProfile.hostname`
    DhcpClientHostname,
    /// `DhcpClientProfile.client_id`
    DhcpClientClientId,
    /// `DhcpClientProfile.release_on_shutdown`
    DhcpClientReleaseOnShutdown,
    /// `DhcpClientProfile.request_dns`
    DhcpClientRequestDns,
    /// `DhcpClientProfile.request_ntp`
    DhcpClientRequestNtp,
    /// `Subinterface.dhcp_client`
    InterfaceDhcpClient,
    /// `MulticastRouting.anycast_rp` (#2066). Appended, like the next four.
    MulticastAnycastRp,
    /// `AnycastRp.self_address`
    MulticastAnycastRpSelf,
    /// `AnycastRp.peers`
    MulticastAnycastRpPeer,
    /// `MulticastRouting.ssm_map`
    MulticastSsmMap,
    /// `SsmMap.sources`
    MulticastSsmMapSource,
}

/// What an operation does, authored by `nos-config` and served to any client
/// over IPC (`Request::Describe` / `Event::Descriptions`). Deliberately has
/// no "usage" field — exact invocation syntax (argument order, keywords) is
/// specific to each client and doesn't belong here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandDoc {
    /// The topic this documentation belongs to.
    pub topic: Topic,
    /// One-line description.
    pub summary: String,
    /// Fuller explanation, including caveats or side effects.
    pub detail: String,
}
