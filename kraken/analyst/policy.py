"""
Rule level authority to act, and the record of the model disagreeing.

Day 6 produced the case this module exists for. A live grant of cluster admin
was read by the model as routine administration, the verdict settled at
needs_review, and the Responder therefore refused to touch it. The pod that
had
been exec'd into was quarantined. The privilege escalation, which mattered
more, was left in place until the cluster was destroyed.

The first diagnosis was that the model outvoted the rules. That was wrong, and
the real finding is more interesting. The finding the rules were given records
the resource as clusterrolebindings and the object as demo-escalate. The name
of
the role that was granted appears nowhere in it, because the detector reads
object identity and not request bodies. So the rule that exists for cluster
admin grants never matched a thing, and the weaker rule for role bindings capped
the verdict at needs_review. The platform did not overrule itself. It never
knew.

The response to not knowing which permission was handed out is to treat the
handing out as sufficient. A non infrastructure identity rewriting cluster wide
permissions for the first time in its recorded history is actionable whether
the role was cluster-admin or something harmless, because we cannot yet tell
the difference and the cost of being wrong is asymmetric.

Two things this module deliberately does not do.

It never lowers an assessment. The model may raise alarm and never soften it,
and these rules may raise it and never soften it. Every path here either returns
the verdict untouched or raises it.

It does not derive its lists. Day 6 also produced the case for that: an
allowlist computed from another mapping silently lost an implemented capability
and nothing failed until the constant itself was printed and read.
# Prefixes only, and deliberately no matching on substrings of a role's name.
# An AWS service linked role called AWSServiceRoleForAmazonEKS is not treated as
# infrastructure here, because being exempt from automatic containment is a
# privilege and a name is not evidence. The detector already made this call and
# the cross-check below is what caught me making the opposite one.
"""

ACTIONABLE = "likely_malicious"
ACTIONABLE_CONFIDENCE = "high"

# Verbs that change something. Reading a role binding is not a grant.
MUTATING_VERBS = (
    "create",
    "delete",
    "deletecollection",
    "patch",
    "update",
)

# Written out by hand, one line each, never computed from anything.
AUTHORITY_RESOURCES = (
    (
        "clusterrolebindings",
        "a cluster wide role binding was created or changed",
    ),
    (
        "clusterroles",
        "a cluster wide role was created or changed",
    ),
    (
        "validatingwebhookconfigurations",
        "admission control was created or changed",
    ),
    (
        "mutatingwebhookconfigurations",
        "admission control was created or changed",
    ),
)


INFRASTRUCTURE_PREFIXES = ("system:", "eks:")   



def principal_is_infrastructure(principal):
    if not principal:
        return False

    name = str(principal)

    for prefix in INFRASTRUCTURE_PREFIXES:
        if name.startswith(prefix):
            return True

    return False


def resource_tail(resource):
    """Return the final non-empty segment of a resource key."""

    if not resource:
        return ""

    parts = [segment for segment in str(resource).split("/") if segment]

    if not parts:
        return ""

    return parts[-1]


def reason_for_resource(resource):
    """Return the authority reason for a resource, or None."""

    tail = resource_tail(resource)

    if not tail:
        return None

    for needle, reason in AUTHORITY_RESOURCES:
        if tail == needle:
            return reason

    return None


def mutating_verbs(verbs):
    """Return only verbs that can change cluster state."""

    if not verbs:
        return []

    names = list(verbs.keys()) if isinstance(verbs, dict) else list(verbs)

    return sorted(
        str(name)
        for name in names
        if str(name) in MUTATING_VERBS
    )


def override_for(finding, infrastructure=None):
    """Return the grounds for acting without the model, or None.

    infrastructure is supplied by the caller rather than computed here. The
    triage layer already classifies principals and a second opinion about that
    in this file would be a second source of truth waiting to disagree.
    """

    if infrastructure is None:
        infrastructure = principal_is_infrastructure(finding.get("principal"))

    if infrastructure:
        return None

    reason = reason_for_resource(finding.get("resource"))

    if not reason:
        return None

    verbs = mutating_verbs(finding.get("verbs"))

    if not verbs:
        return None

    return {
        "reason": reason,
        "verbs": verbs,
    }


def authority_note(override, model_assessment):
    """Explain why the rule acted and what the model assessed."""

    return (
        "structural authority: {} using {}. the model assessed this as {}."
        .format(
            override["reason"],
            ", ".join(override["verbs"]),
            model_assessment or "unknown",
        )
    )