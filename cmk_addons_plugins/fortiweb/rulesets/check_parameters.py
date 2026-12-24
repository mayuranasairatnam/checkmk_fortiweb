"""
Configure thresholds by FortiWeb service item.

Set upper utilization thresholds and lower remaining lifetime thresholds.
"""
from cmk.rulesets.v1 import Title
from cmk.rulesets.v1.form_specs import DefaultValue, DictElement, Dictionary, Float, LevelDirection, Percentage, SimpleLevels
from cmk.rulesets.v1.rule_specs import CheckParameters, HostAndItemCondition, Topic


def parameter_form():
    """
    Build the threshold form.

    Input:
        None.

    Output:
        Dictionary with utilization, signature age and remaining lifetime thresholds.

    """
    return Dictionary(elements={
        "signature_age": DictElement(required=False, parameter_form=SimpleLevels[float](
            title=Title("Signature age"), form_spec_template=Float(unit_symbol="days"),
            level_direction=LevelDirection.UPPER, prefill_fixed_levels=DefaultValue((7.0, 14.0)))),
        "levels": DictElement(required=True, parameter_form=SimpleLevels[float](
            title=Title("Utilization"), form_spec_template=Percentage(),
            level_direction=LevelDirection.UPPER, prefill_fixed_levels=DefaultValue((80.0, 90.0)))),
        "days": DictElement(required=True, parameter_form=SimpleLevels[float](
            title=Title("Remaining lifetime"), form_spec_template=Float(unit_symbol="days"),
            level_direction=LevelDirection.LOWER, prefill_fixed_levels=DefaultValue((30.0, 14.0)))),
    })


rule_spec_fortiweb = CheckParameters(
    name="fortiweb", title=Title("FortiWeb utilization and expiration"), topic=Topic.NETWORKING,
    parameter_form=parameter_form, condition=HostAndItemCondition(item_title=Title("Service item")))
