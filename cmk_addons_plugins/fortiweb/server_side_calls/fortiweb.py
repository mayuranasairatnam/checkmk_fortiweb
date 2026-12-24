"""
Build FortiWeb special-agent commands with Checkmk secret references.
"""
from cmk.server_side_calls.v1 import Secret, SpecialAgentCommand, SpecialAgentConfig, noop_parser


def commands(params, host_config):
    """
    Build a FortiWeb command from the special-agent rule and host address.

    Input:
        params: FortiWeb rule parameters, including the tls choice and the user and password reference.
        host_config: Checkmk host configuration.

    Output:
        Yields the command arguments for the FortiWeb special agent.

    """
    password = params.get('password')
    if not isinstance(password, Secret):
        raise TypeError('Expected a Checkmk Secret for the password')
    address = host_config.primary_ip_config.address or host_config.name
    args = ['--address', address, '--user', params['user'], '--password-id', password]
    if params.get('port') is not None:
        args.extend(['--port', str(params['port'])])
    if params.get('timeout') is not None:
        args.extend(['--timeout', str(params['timeout'])])
    if params.get("tls", "verify") == "skip":
        args.append('--no-cert-check')
    yield SpecialAgentCommand(command_arguments=args)


special_agent_fortiweb = SpecialAgentConfig(name='fortiweb', parameter_parser=noop_parser, commands_function=commands)
