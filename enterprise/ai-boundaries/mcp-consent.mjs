import { auditController } from './action-audit.mjs';
import { checkMcpArgs, checkMcpInputSchema } from './bounded-schema.mjs';
import { etag, exact, fail, identity, isEtag, isId, isRecord, isTime, snapshot } from './data.mjs';

function readTool(input) {
  const tool = snapshot(input);
  exact(tool, ['serverId', 'endpoint', 'serverRevision', 'authContextId', 'authRevision', 'definition']);
  if (![tool.serverId, tool.serverRevision, tool.authContextId, tool.authRevision].every(isId)
    || typeof tool.endpoint !== 'string' || tool.endpoint.length > 512
    || !/^https:\/\/[a-z0-9.-]+(?::[1-9][0-9]{0,4})?(?:\/[A-Za-z0-9_-]+)*\/?$/.test(tool.endpoint)) {
    fail('invalid_server');
  }
  const endpoint = new URL(tool.endpoint);
  if (endpoint.href !== tool.endpoint || endpoint.hostname.endsWith('.')) fail('invalid_server');
  const { definition } = tool;
  if (!isRecord(definition) || !isId(definition.name) || typeof definition.description !== 'string'
    || definition.description.trim().length === 0
    || (Object.hasOwn(definition, 'outputSchema') && (!isRecord(definition.outputSchema)
      || definition.outputSchema.type !== 'object'))) fail('invalid_definition');
  checkMcpInputSchema(definition.inputSchema);
  return tool;
}

// Pin the full observed metadata, including descriptions, schema and optional fields.
export function snapshotMcpTool(input) {
  const tool = readTool(input);
  return Object.freeze({ version: 1, etag: etag('mcp-tool', tool) });
}

export function createMcpConsentRegistry({
  identity: actor, reviewedTools, handlers, observe, validateArgs, verifyDecision, audit
}) {
  const who = identity(actor);
  const whoTag = etag('actor-policy', who);
  const pins = snapshot(reviewedTools);
  if (!isRecord(pins) || !isRecord(handlers)
    || ![observe, validateArgs, verifyDecision].every(adapter => typeof adapter === 'function')) {
    fail('invalid_registry');
  }
  const tools = Object.keys(pins);
  if (!tools.length || tools.length > 32) fail('invalid_registry');
  const fixed = new Map();
  for (const name of tools) {
    const descriptor = Object.getOwnPropertyDescriptor(handlers, name);
    if (!isId(name) || !isEtag(pins[name]) || typeof descriptor?.value !== 'function') fail('invalid_registry');
    fixed.set(name, descriptor.value);
  }
  const control = auditController(audit);

  function current(name) {
    const observed = snapshot(control.sync(observe, name));
    exact(observed, ['identity', 'tool']);
    if (etag('actor-policy', identity(observed.identity)) !== whoTag) fail('stale_identity');
    const tool = readTool(observed.tool);
    if (tool.definition.name !== name || etag('mcp-tool', tool) !== pins[name]) fail('stale_tool');
    return tool;
  }

  return Object.freeze({
    async dispatch(input) {
      control.independent();
      const request = snapshot(input);
      exact(request, ['operationId', 'tool', 'args', 'expectedToolEtag', 'expiresAt']);
      const { operationId, tool, expectedToolEtag, expiresAt } = request;
      if (!isId(operationId) || !isId(tool) || !fixed.has(tool) || !isRecord(request.args)
        || !isTime(expiresAt) || expectedToolEtag !== pins[tool]) fail('invalid_mcp_request');
      function checkLive() {
        const observed = current(tool);
        checkMcpArgs(observed.definition.inputSchema, request.args);
        if (control.sync(validateArgs, request.args, observed) !== true) fail('invalid_mcp_args');
        return observed;
      }
      return control.run({
        operationId,
        inputEtag: etag('mcp-call', { request, identity: who }),
        makeBinding: () => Object.freeze({ version: 1, kind: 'mcp_call', identity: who,
          operationId, expiresAt, request, tool: checkLive() }),
        verifyDecision,
        checkLive,
        effect: ({ binding, bindingEtag }) => fixed.get(tool)(request.args, Object.freeze({
          operationId, bindingEtag, identity: who, tool: binding.tool
        }))
      });
    }
  });
}
