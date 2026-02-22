// src/index.ts — Public API barrel export
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Linnix-Commercial

export { UdsTransport, DEFAULT_UDS_PATH } from "./transport.js";
export type { TransportOptions } from "./transport.js";

export { OpenClawSkill, OpenClawError } from "./tools.js";

export type {
  MandateRequest,
  MandateResponse,
  MandateKeyInfo,
  MandateStatus,
  MandateStats,
  MandateHealth,
  ExecutionReceipt,
  ExecutionDetails,
  AttestationDetails,
  DomainSeparator,
  AgentCard,
  ClawExtension,
  SettlementInfo,
  HandshakeRequest,
  HandshakeResponse,
  AuthorizeResult,
  StatusResult,
  RevokeResult,
} from "./types.js";
