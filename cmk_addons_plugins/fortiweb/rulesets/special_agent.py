#!/usr/bin/env python3
"""
Configuration ruleset for the FortiWeb special agent.
"""

from cmk.rulesets.v1 import Help, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    Password,
    SingleChoice,
    SingleChoiceElement,
    String,
    migrate_to_password,
    validators,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic


def _parameter_form() -> Dictionary:
    """
    Build the agent settings with TLS verification enabled by default.

    Input:
        None.

    Output:
        Dictionary form using the current tls key and validation rules.

    """
    return Dictionary(
        title=Title("FortiWeb via REST API"),
        help_text=Help("Use a read-only monitoring account for the root domain."),
        elements={
            "user": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("User name"),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "password": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("Password"),
                    help_text=Help("FortiWeb administrator password."),
                    migrate=migrate_to_password,
                ),
            ),
            "port": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("TCP port"),
                    prefill=DefaultValue(443),
                    custom_validate=(validators.NetworkPort(),),
                ),
            ),
            "tls": DictElement(parameter_form=SingleChoice(
                title=Title("TLS certificate verification"),
                elements=[
                    SingleChoiceElement(name="verify", title=Title("Verify certificate")),
                    SingleChoiceElement(name="skip", title=Title("Skip certificate verification")),
                ],
                prefill=DefaultValue("verify"),
            )),
            "timeout": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Request timeout"),
                    unit_symbol="seconds",
                    prefill=DefaultValue(10),
                    custom_validate=(validators.NumberInRange(min_value=1),),
                ),
            ),
        },
    )


rule_spec_fortiweb = SpecialAgent(
    name="fortiweb",
    title=Title("FortiWeb"),
    topic=Topic.NETWORKING,
    parameter_form=_parameter_form,
)
