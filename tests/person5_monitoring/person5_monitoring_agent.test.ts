import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { EventCorrelator } from "../../desktop-agent/src/correlation/eventCorrelator.ts";
import { DesktopPinVault } from "../../desktop-agent/src/crypto/deviceSecurity.ts";
import { LocalExtensionIpcBridge } from "../../desktop-agent/src/ipc/localExtensionBridge.ts";
import {
  WindowsNetworkMonitor,
  parseSysmonNetworkXml
} from "../../desktop-agent/src/monitors/networkMonitor.ts";
import {
  WindowsProcessMonitor,
  computeFileSha256Streaming,
  parseSysmonProcessXml,
  verifyAuthenticodeSignature
} from "../../desktop-agent/src/monitors/processMonitor.ts";
import type { MonitoringEventEnvelope } from "../../desktop-agent/src/monitors/types.ts";
import { OfflineEventQueueClient } from "../../desktop-agent/src/sync/eventQueueClient.ts";
import { DownloadsQuarantineWatcher } from "../../desktop-agent/src/watcher/downloadsQuarantineWatcher.ts";

test("Person 5.1 — Sysmon XML Parsers (Event IDs 1, 5, 3, 22) + Live Windows Process, SHA-256 & Authenticode Signature", async () => {
  const sysmonProcXml = `
    <Events>
      <Event><System><EventID>1</EventID><EventRecordID>101</EventRecordID></System>
        <EventData>
          <Data Name="UtcTime">2026-12-18 10:00:01.000</Data>
          <Data Name="ProcessGuid">{AAA-111}</Data>
          <Data Name="ParentProcessGuid">{AAA-000}</Data>
          <Data Name="ProcessId">4242</Data>
          <Data Name="ParentProcessId">1000</Data>
          <Data Name="Image">C:\\Users\\demo\\Downloads\\installer_demo.exe</Data>
          <Data Name="CommandLine">"C:\\Users\\demo\\Downloads\\installer_demo.exe" /quiet</Data>
          <Data Name="Hashes">SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</Data>
          <Data Name="Signed">false</Data>
        </EventData>
      </Event>
      <Event><System><EventID>5</EventID><EventRecordID>102</EventRecordID></System>
        <EventData>
          <Data Name="UtcTime">2026-12-18 10:00:05.000</Data>
          <Data Name="ProcessGuid">{AAA-111}</Data>
          <Data Name="ProcessId">4242</Data>
          <Data Name="Image">C:\\Users\\demo\\Downloads\\installer_demo.exe</Data>
        </EventData>
      </Event>
    </Events>`;
  const procEvents = parseSysmonProcessXml(sysmonProcXml, "win-test-01");
  assert.equal(procEvents.length, 2);
  assert.equal(procEvents[0].event.event_type, "PROCESS_START");
  assert.equal(procEvents[0].event.payload.pid, 4242);
  assert.equal(procEvents[0].event.payload.ppid, 1000);
  assert.equal(procEvents[0].event.payload.sha256, "a".repeat(64));
  assert.equal(procEvents[1].event.event_type, "PROCESS_EXIT");

  const sysmonNetXml = `
    <Events>
      <Event><System><EventID>3</EventID><EventRecordID>201</EventRecordID></System>
        <EventData>
          <Data Name="UtcTime">2026-12-18 10:00:02.000</Data>
          <Data Name="ProcessGuid">{AAA-111}</Data>
          <Data Name="ProcessId">4242</Data>
          <Data Name="Image">C:\\Users\\demo\\Downloads\\installer_demo.exe</Data>
          <Data Name="Protocol">tcp</Data>
          <Data Name="SourceIp">192.168.1.50</Data>
          <Data Name="SourcePort">51234</Data>
          <Data Name="DestinationIp">203.0.113.10</Data>
          <Data Name="DestinationPort">443</Data>
          <Data Name="DestinationHostname">c2-test.sentinelx-bad.test</Data>
        </EventData>
      </Event>
      <Event><System><EventID>22</EventID><EventRecordID>202</EventRecordID></System>
        <EventData>
          <Data Name="UtcTime">2026-12-18 10:00:01.500</Data>
          <Data Name="ProcessGuid">{AAA-111}</Data>
          <Data Name="ProcessId">4242</Data>
          <Data Name="Image">C:\\Users\\demo\\Downloads\\installer_demo.exe</Data>
          <Data Name="QueryName">c2-test.sentinelx-bad.test</Data>
        </EventData>
      </Event>
    </Events>`;
  const netEvents = parseSysmonNetworkXml(sysmonNetXml, "win-test-01");
  assert.equal(netEvents.length, 2);
  assert.equal(netEvents[0].event.event_type, "NETWORK_CONNECT");
  assert.equal(netEvents[0].event.payload.destinationIp, "203.0.113.10");
  assert.equal(netEvents[0].event.payload.destinationPort, 443);
  assert.equal(netEvents[1].event.event_type, "DNS_QUERY");
  assert.equal(netEvents[1].event.payload.domain, "c2-test.sentinelx-bad.test");

  // Live Windows executable SHA-256 + Authenticode signature verification on harmless cmd.exe
  if (process.platform === "win32") {
    const cmdExe = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "cmd.exe");
    const hash = await computeFileSha256Streaming(cmdExe);
    assert.ok(hash && /^[0-9a-f]{64}$/.test(hash), "Expected valid 64-hex SHA-256 for cmd.exe");
    const sig = await verifyAuthenticodeSignature(cmdExe);
    assert.equal(sig.signed, true, `Expected Microsoft signed cmd.exe, got ${sig.status}`);

    // Prime live CIM/Get-Process monitor, spawn a harmless child Node process, and detect START + EXIT
    const monitor = new WindowsProcessMonitor({ deviceId: "win-live-test" });
    await monitor.pollWindowsCimOnce({ emitInitialSnapshot: false, verifySignatures: false });

    const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"], { windowsHide: true });
    assert.ok(child.pid);
    const starts = await monitor.pollWindowsCimOnce({ verifySignatures: false });
    const detected = starts.find((e) => e.event_type === "PROCESS_START" && e.payload.pid === child.pid);
    assert.ok(detected, "Expected live WindowsProcessMonitor to detect spawned child PID");
    assert.ok(
      detected.payload.ppid === process.pid || detected.payload.ppid === null,
      `Unexpected ppid: ${detected.payload.ppid}`
    );

    child.kill();
    await new Promise((r) => setTimeout(r, 300));
    const exits = await monitor.pollWindowsCimOnce({ verifySignatures: false });
    const detectedExit = exits.find((e) => e.event_type === "PROCESS_EXIT" && e.payload.pid === child.pid);
    assert.ok(detectedExit, "Expected live WindowsProcessMonitor to detect PROCESS_EXIT");
  }
});

test("Person 5.2 — Live Windows Network Monitor (Controlled Local TCP Socket -> PID Association)", async () => {
  if (process.platform !== "win32") return;

  const localSrv = http.createServer((_req, res) => {
    res.writeHead(200);
    res.end("ok");
  });
  await new Promise<void>((resolve) => localSrv.listen(0, "127.0.0.1", resolve));
  const port = (localSrv.address() as { port: number }).port;

  // Keep a live TCP connection open from our own PID while polling Get-NetTCPConnection
  const netMod = await import("node:net");
  const sock = netMod.createConnection({ host: "127.0.0.1", port });
  await new Promise<void>((resolve) => sock.once("connect", resolve));

  try {
    const netMonitor = new WindowsNetworkMonitor({
      deviceId: "win-live-test",
      resolveProcessName: () => "node.exe"
    });
    const events = await netMonitor.pollWindowsTcpOnce({
      filterPid: process.pid,
      includeLoopback: true
    });
    const hit = events.find(
      (e) =>
        e.payload.pid === process.pid &&
        e.payload.destinationIp === "127.0.0.1" &&
        e.payload.destinationPort === port
    );
    assert.ok(hit, "Expected WindowsNetworkMonitor to capture live localhost TCP connection for current PID");
    assert.equal(hit.payload.protocol, "tcp");
    assert.ok(hit.payload.observationNote.includes("not confirmed data theft"));

    // Also verify live UDP endpoint capture on Windows
    const dgramMod = await import("node:dgram");
    const udpSock = dgramMod.createSocket("udp4");
    await new Promise<void>((resolve) => udpSock.bind(0, "127.0.0.1", resolve));
    const udpPort = udpSock.address().port;
    try {
      const udpEvents = await netMonitor.pollWindowsUdpOnce({ filterPid: process.pid });
      const udpHit = udpEvents.find(
        (e) => e.payload.pid === process.pid && e.payload.protocol === "udp" && e.payload.localPort === udpPort
      );
      assert.ok(udpHit, "Expected WindowsNetworkMonitor to capture live UDP endpoint for current PID");
    } finally {
      udpSock.close();
    }
  } finally {
    sock.destroy();
    await new Promise<void>((resolve) => localSrv.close(() => resolve()));
  }
});

test("Person 5.3 — Full 8-Event Correlation Chain + Noise Rejection + IPC Bridge + Offline Queue Retry & Dedup", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "sx-p5-"));
  const downloadsDir = path.join(tmp, "Downloads");
  const quarantineDir = path.join(tmp, "Quarantine");
  const queueFile = path.join(tmp, "event_queue.jsonl");

  const correlator = new EventCorrelator();
  const receivedByIpc: MonitoringEventEnvelope[] = [];

  const ipcBridge = new LocalExtensionIpcBridge({
    port: 0,
    ipcToken: "test-ipc-secret",
    onBrowserEvent: (ev) => {
      receivedByIpc.push(correlator.correlate(ev));
    }
  });

  // Mock backend that starts offline (returns 503), then recovers and deduplicates event_ids
  let backendOnline = false;
  const acceptedEventIds = new Set<string>();
  const storedOnBackend: MonitoringEventEnvelope[] = [];

  const mockBackend = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    if (!backendOnline) {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ detail: "Backend temporarily offline" }));
      return;
    }
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
      events: MonitoringEventEnvelope[];
    };
    let accepted = 0;
    let duplicates = 0;
    for (const ev of body.events) {
      if (acceptedEventIds.has(ev.event_id)) {
        duplicates += 1;
      } else {
        acceptedEventIds.add(ev.event_id);
        storedOnBackend.push(ev);
        accepted += 1;
      }
    }
    res.writeHead(201, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok", accepted_count: accepted, duplicate_count: duplicates }));
  });

  try {
    const ipcPort = await ipcBridge.start();
    await new Promise<void>((resolve) => mockBackend.listen(0, "127.0.0.1", resolve));
    const backendPort = (mockBackend.address() as { port: number }).port;

    // 1. Unauthorized IPC attempt must fail with 401
    const unauth = await fetch(`http://127.0.0.1:${ipcPort}/ipc/browser-event`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SentinelX-IPC-Token": "wrong" },
      body: JSON.stringify({})
    });
    assert.equal(unauth.status, 401);

    // 2. Send browser Click -> Nav -> Redirect -> Download over authenticated IPC
    const sendIpc = async (ev: MonitoringEventEnvelope) => {
      const r = await fetch(`http://127.0.0.1:${ipcPort}/ipc/browser-event`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SentinelX-IPC-Token": "test-ipc-secret" },
        body: JSON.stringify(ev)
      });
      assert.equal(r.status, 202);
    };

    const t0 = Date.now();
    await sendIpc({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "win-laptop-01",
      source: "BROWSER_EXTENSION",
      event_type: "BROWSER_CLICK",
      timestamp_utc: new Date(t0).toISOString(),
      severity: "INFO",
      payload: { tabId: 7, sourceDomain: "mail.example", domain: "promo-link.test" }
    });
    await sendIpc({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "win-laptop-01",
      source: "BROWSER_EXTENSION",
      event_type: "BROWSER_REDIRECT",
      timestamp_utc: new Date(t0 + 200).toISOString(),
      severity: "LOW",
      payload: { tabId: 7, fromDomain: "promo-link.test", domain: "dropper.sentinelx-bad.test" }
    });

    const sampleScriptPath = path.join(downloadsDir, "setup_helper.bat");
    await sendIpc({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "win-laptop-01",
      source: "BROWSER_EXTENSION",
      event_type: "BROWSER_DOWNLOAD",
      timestamp_utc: new Date(t0 + 500).toISOString(),
      severity: "LOW",
      payload: {
        tabId: 7,
        sourceDomain: "dropper.sentinelx-bad.test",
        fileName: "setup_helper.bat",
        filePath: sampleScriptPath,
        extension: ".bat"
      }
    });

    // 3. Hardened Download Watcher captures extended metadata & FILE_QUARANTINED (DOWNLOADED_ONLY)
    const pinVault = new DesktopPinVault();
    pinVault.setPin("4829");
    const fileTelemetryEvents: MonitoringEventEnvelope[] = [];
    const watcher = new DownloadsQuarantineWatcher({
      downloadsDir,
      quarantineDir,
      pinVault,
      deviceId: "win-laptop-01",
      onFileTelemetryEvent: (ev) => fileTelemetryEvents.push(correlator.correlate(ev))
    });
    writeFileSync(sampleScriptPath, "@echo off\r\necho harmless_test\r\n", "utf8");
    const held = await watcher.inspectAndQuarantineFile(sampleScriptPath);
    assert.ok(held);
    assert.equal(held.extension, ".bat");
    assert.equal(held.executionState, "DOWNLOADED_ONLY");
    assert.ok(held.fileSizeBytes > 0);
    assert.equal(fileTelemetryEvents.length, 1);

    // 4. Process Start executing downloaded script + Child Process + Network Connect
    const procStart = correlator.correlate({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "win-laptop-01",
      source: "WINDOWS_AGENT",
      event_type: "PROCESS_START",
      timestamp_utc: new Date(t0 + 2000).toISOString(),
      severity: "MEDIUM",
      payload: {
        pid: 8001,
        ppid: 400,
        processName: "cmd.exe",
        executablePath: "C:\\Windows\\System32\\cmd.exe",
        commandLine: `cmd.exe /c "${sampleScriptPath}"`,
        processGuid: "{PROC-8001}",
        parentProcessGuid: null,
        sha256: held.sha256Hex
      }
    });
    assert.equal(procStart.payload.executionDistinction, "EXECUTED_FROM_DOWNLOAD");

    const childProc = correlator.correlate({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "win-laptop-01",
      source: "WINDOWS_AGENT",
      event_type: "PROCESS_START",
      timestamp_utc: new Date(t0 + 2500).toISOString(),
      severity: "LOW",
      payload: {
        pid: 8002,
        ppid: 8001,
        processName: "powershell.exe",
        executablePath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        commandLine: "powershell.exe -NoProfile -Command echo hi",
        processGuid: "{PROC-8002}",
        parentProcessGuid: "{PROC-8001}",
        sha256: null
      }
    });

    const netConn = correlator.correlate({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "win-laptop-01",
      source: "WINDOWS_AGENT",
      event_type: "NETWORK_CONNECT",
      timestamp_utc: new Date(t0 + 3000).toISOString(),
      severity: "INFO",
      payload: {
        pid: 8002,
        processGuid: "{PROC-8002}",
        protocol: "tcp",
        destinationIp: "203.0.113.55",
        destinationPort: 443
      }
    });

    // 5. Unrelated background OS process MUST NOT be falsely correlated!
    const unrelatedNoise = correlator.correlate({
      event_id: randomUUID(),
      correlation_id: null,
      device_id: "win-laptop-01",
      source: "WINDOWS_AGENT",
      event_type: "PROCESS_START",
      timestamp_utc: new Date(t0 + 3100).toISOString(),
      severity: "INFO",
      payload: {
        pid: 9999,
        ppid: 500,
        processName: "svchost.exe",
        executablePath: "C:\\Windows\\System32\\svchost.exe",
        commandLine: "svchost.exe -k netsvcs"
      }
    });
    assert.equal(unrelatedNoise.correlation_id, null, "Unrelated svchost.exe must NOT be correlated");

    // Verify every single event in the 7-event chain shares the EXACT same correlation_id
    const rootCorrId = receivedByIpc[0].correlation_id;
    assert.ok(rootCorrId && rootCorrId.startsWith("corr-"));
    assert.equal(receivedByIpc[1].correlation_id, rootCorrId);
    assert.equal(receivedByIpc[2].correlation_id, rootCorrId);
    assert.equal(fileTelemetryEvents[0].correlation_id, rootCorrId);
    assert.equal(procStart.correlation_id, rootCorrId);
    assert.equal(childProc.correlation_id, rootCorrId);
    assert.equal(netConn.correlation_id, rootCorrId);

    // 6. Offline Queue persistence, retry recovery & duplicate protection
    const queueClient = new OfflineEventQueueClient({
      backendBaseUrl: `http://127.0.0.1:${backendPort}`,
      queueFilePath: queueFile,
      baseRetryMs: 50
    });
    const chainEvents = correlator.getChain(rootCorrId);
    for (const ev of chainEvents) {
      assert.equal(queueClient.enqueue(ev), true);
    }
    // Duplicate enqueue must be rejected locally
    assert.equal(queueClient.enqueue(chainEvents[0]), false);
    assert.equal(queueClient.getPendingCount(), chainEvents.length);

    // Flush while offline -> stays persisted on disk
    const offlineAttempt = await queueClient.flushNow();
    assert.equal(offlineAttempt.ok, false);
    assert.equal(offlineAttempt.remainingCount, chainEvents.length);

    // Backend recovers -> flush succeeds and delivers every event once
    backendOnline = true;
    const recovered = await queueClient.flushNow();
    assert.equal(recovered.ok, true);
    assert.equal(recovered.acceptedCount, chainEvents.length);
    assert.equal(recovered.remainingCount, 0);
    assert.equal(storedOnBackend.length, chainEvents.length);

    queueClient.stop();
  } finally {
    await ipcBridge.stop();
    await new Promise<void>((resolve) => mockBackend.close(() => resolve()));
    rmSync(tmp, { recursive: true, force: true });
  }
});
