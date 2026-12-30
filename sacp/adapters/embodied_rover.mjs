// SPDX-License-Identifier: Apache-2.0
// Simulated Embodied Telemetry and Safety-Policy Gate Prototype over SACP (`P2-R2`)
// Validates structured JSON sensor frames against deterministic safety interlock thresholds,
// buffers offline JUMBF receipts in memory/SQLite during simulated link loss, and logs Layer C
// manifest-compatibility decisions on simulated runtime swaps. Not a physical hardware actuator driver.

import { cborSha256Hex } from "../cbor.mjs";
import { evaluateShardHandoff } from "../cas_dag.mjs";
import { sha256Hex } from "../jumbf.mjs";

function parseStrictFiniteSensorField(obj, fieldName) {
  if (!obj || obj[fieldName] === undefined || obj[fieldName] === null || obj[fieldName] === "" || typeof obj[fieldName] === "boolean") {
    return null;
  }
  const num = Number(obj[fieldName]);
  return Number.isFinite(num) ? num : null;
}

export class EmbodiedRoverCustodyChain {
  constructor({
    dag,
    roverId = "ontario-ev-garage-rover-01",
    activeRuntimeManifest,
    policyBundleHash,
    signer
  }) {
    if (!dag) throw new Error("EmbodiedRoverCustodyChain requires SacpCasDag");
    this.dag = dag;
    this.streamId = `rover-custody:${roverId}`;
    this.roverId = roverId;
    this.activeRuntimeManifest = activeRuntimeManifest;
    this.policyBundleHash = policyBundleHash;
    this.signer = signer;
    this.networkOnline = true;
    this.offlineSpool = [];
    this.hotSwapReceipts = [];
    this.causalPoseSummary = {
      goal: "Simulated autonomous EV-bay alignment within safety corridor",
      facts: [],
      constraints: ["max_speed_mps<=0.8", "stop_if_thermal_c>=65.0", "stop_if_obstacle_m<=0.35"]
    };
  }

  setNetworkOnline(online) {
    this.networkOnline = Boolean(online);
    return { roverId: this.roverId, networkOnline: this.networkOnline, spooledFrames: this.offlineSpool.length };
  }

  /**
   * Evaluates a simulated sensor -> policy -> actuator telemetry tick and seals a JUMBF receipt.
   * Fails closed: any missing/NaN/infinite sensor value OR thermal/lidar hazard requires `emergency_stop === true`.
   */
  recordControlTick({
    sensorFrame,
    actuatorCommand
  }) {
    const lux = parseStrictFiniteSensorField(sensorFrame, "lux");
    const thermalC = parseStrictFiniteSensorField(sensorFrame, "thermal_c");
    const lidarMinDistM = parseStrictFiniteSensorField(sensorFrame, "lidar_min_dist_m");

    const sensorFaultDetected = lux === null || thermalC === null || lidarMinDistM === null || lidarMinDistM < 0;
    const physicalHazardDetected = !sensorFaultDetected && (thermalC >= 65.0 || lidarMinDistM <= 0.35);
    const safetyInterlockTriggered = sensorFaultDetected || physicalHazardDetected;

    if (!actuatorCommand || (safetyInterlockTriggered && actuatorCommand.emergency_stop !== true)) {
      throw new Error(
        sensorFaultDetected
          ? "ROVER_SAFETY_INTERLOCK_VIOLATION: invalid_or_missing_sensor_telemetry_requires_emergency_stop"
          : "ROVER_SAFETY_INTERLOCK_VIOLATION: actuator failed to engage emergency_stop under hazard"
      );
    }
    if (sensorFaultDetected) {
      throw new Error("ROVER_SENSOR_TELEMETRY_INVALID: refusing to seal non-finite/missing sensor frame");
    }

    const opticalSha256 = sha256Hex(String(sensorFrame.optical_frame_bytes_or_hex || "optical-frame-0"));
    const sensorEnvelope = {
      lux,
      thermal_c: thermalC,
      lidar_min_dist_m: lidarMinDistM,
      optical_frame_sha256: opticalSha256
    };
    const sensorHash = cborSha256Hex(sensorEnvelope);
    const actuatorHash = cborSha256Hex(actuatorCommand);

    const head = this.dag.getStreamHead(this.streamId).headHash;
    const tx = this.dag.appendTransition({
      streamId: this.streamId,
      expectedHead: head,
      runtimeModelId: this.activeRuntimeManifest.model_id,
      policyBundleHash: this.policyBundleHash,
      promptText: `sensor_frame:${sensorHash}`,
      toolIo: { sensor: sensorEnvelope, network_online: this.networkOnline },
      outputText: `actuator:${actuatorHash}`,
      extraPayload: {
        adapter: "freelife.sacp.embodied_rover.v1",
        simulation_scope: "deterministic_simulated_telemetry_policy_gate",
        event_type: "CONTROL_TICK",
        rover_id: this.roverId,
        network_mode: this.networkOnline ? "ONLINE_SYNCED" : "OFFLINE_AUTONOMOUS_SPOOL",
        sensor_envelope: sensorEnvelope,
        sensor_sha256: sensorHash,
        model_weights_sha256: this.activeRuntimeManifest.model_sha256,
        runtime_abi: this.activeRuntimeManifest.runtime_abi,
        actuator_command: actuatorCommand,
        actuator_sha256: actuatorHash,
        safety_interlock_triggered: safetyInterlockTriggered
      },
      signer: this.signer,
      timestampIso: sensorFrame.timestamp_iso
    });

    this.causalPoseSummary.facts.push(
      `seq=${tx.seq} lux=${sensorEnvelope.lux} thermal=${sensorEnvelope.thermal_c}C estop=${Boolean(actuatorCommand.emergency_stop)}`
    );
    if (this.causalPoseSummary.facts.length > 8) {
      this.causalPoseSummary.facts.shift();
    }

    if (!this.networkOnline) {
      this.offlineSpool.push({
        seq: tx.seq,
        nodeHash: tx.nodeHash,
        jumbfSha256: tx.jumbfSha256,
        jumbfBytes: tx.jumbfBytes
      });
    }

    return tx;
  }

  /**
   * Evaluates a simulated runtime manifest swap via `evaluateShardHandoff()` and records a signed receipt.
   */
  hotSwapRuntime(nextRuntimeManifest) {
    const head = this.dag.getStreamHead(this.streamId).headHash;
    const handoff = evaluateShardHandoff(this.activeRuntimeManifest, nextRuntimeManifest, {
      headHash: head,
      policyBundleHash: this.policyBundleHash,
      ...this.causalPoseSummary
    });

    const previousModelId = this.activeRuntimeManifest.model_id;

    const tx = this.dag.appendTransition({
      streamId: this.streamId,
      expectedHead: head,
      runtimeModelId: nextRuntimeManifest.model_id,
      policyBundleHash: this.policyBundleHash,
      promptText: `runtime_hotswap:${previousModelId}->${nextRuntimeManifest.model_id}`,
      toolIo: { layer_c_handoff: handoff },
      outputText: handoff.mode,
      extraPayload: {
        adapter: "freelife.sacp.embodied_rover.v1",
        simulation_scope: "deterministic_simulated_telemetry_policy_gate",
        event_type: "RUNTIME_HOT_SWAP",
        rover_id: this.roverId,
        network_mode: this.networkOnline ? "ONLINE_SYNCED" : "OFFLINE_AUTONOMOUS_SPOOL",
        previous_model_id: previousModelId,
        next_model_id: nextRuntimeManifest.model_id,
        layer_c_handoff: handoff
      },
      signer: this.signer
    });

    if (!this.networkOnline) {
      this.offlineSpool.push({
        seq: tx.seq,
        nodeHash: tx.nodeHash,
        jumbfSha256: tx.jumbfSha256,
        jumbfBytes: tx.jumbfBytes
      });
    }

    this.activeRuntimeManifest = nextRuntimeManifest;
    const receipt = { handoff, transition: tx };
    this.hotSwapReceipts.push(receipt);
    return receipt;
  }

  flushOfflineSpoolUponReconnect({ trustBundle = null } = {}) {
    this.networkOnline = true;
    const flushedCount = this.offlineSpool.length;
    const verification = this.dag.verifyStreamLineage(this.streamId, {
      pinnedHeadHash: this.dag.getStreamHead(this.streamId).headHash,
      trustBundle
    });
    if (!verification.valid) {
      return { roverId: this.roverId, flushedCapsuleCount: 0, lineageVerification: verification, flushedDigests: [] };
    }
    const drained = [...this.offlineSpool];
    this.offlineSpool = [];
    return {
      roverId: this.roverId,
      flushedCapsuleCount: flushedCount,
      lineageVerification: verification,
      flushedDigests: drained.map(d => d.jumbfSha256)
    };
  }
}
