"""Exact ownership and cleanup for images imported by a fixture run."""
from pathlib import Path
import re

import lab

NODE_ROLE = re.compile(r"(?:node|service)-[0-9]{2}")
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
IMAGE_ROLES = ("role", "receiver")


def configure_images(state):
    state["images"] = {role: {"tag": f'{state["prefix"]}:{role}'} for role in IMAGE_ROLES}


class FixedEngine(lab.Engine):
    """Track each scratch import under a unique tag and immediately bind its exact ID."""

    def bind(self, state, state_file):
        self.state = state
        self.state_file = state_file

    def call(self, *args, **options):
        if args[:2] != ("image", "import"):
            return super().call(*args, **options)
        archive = Path(args[-1])
        role = archive.stem
        lab.require(role in IMAGE_ROLES, "unknown scratch image role")
        image = self.state["images"][role]
        tag = image["tag"]
        label = f'LABEL {lab.LABEL}="{self.state["prefix"]}"'
        lab.require(self.info("image", tag, optional=True) is None, "exclusive scratch tag already exists")
        value = super().call("image", "import", "--change", label, archive, tag, **options)
        image_id = value.decode().strip()
        lab.require(IMAGE_ID.fullmatch(image_id), "unexpected imported image ID")
        image["id"] = image_id
        lab.record(self.state_file, self.state)
        verify_owned_image(self.state, self.info("image", tag), image_id, tag)
        return value


def verify_owned_image(state, info, image_id, tag):
    lab.require(info["Id"] == image_id and info["Config"]["Labels"].get(lab.LABEL) == state["prefix"]
                and set(info.get("RepoTags") or ()).issubset({tag}), "image ownership or exclusive tag differs")


def remove_owned(engine, state):
    prefix = state["prefix"]
    lab.require(lab.RESOURCE.fullmatch(prefix), "invalid cleanup scope")
    roles = list(dict.fromkeys([*state["roles"], *state.get("estateRoles", [])]))
    details = {"containers": [], "network": None, "images": [], "verifiedAbsentImages": []}
    for role in roles:
        lab.require(role in (*lab.ROLES, "issuer", "observer", "edge", "origin-1", "origin-2", "sni-observer", "graph-observer") or NODE_ROLE.fullmatch(role), "unknown cleanup role")
        name = lab.resource(state, role)
        info = engine.info("container", name, optional=True)
        if info is not None:
            lab.require(info["Config"]["Labels"].get(lab.LABEL) == prefix, "refusing unrelated container")
            engine.call("container", "rm", "--force", info["Id"])
            details["containers"].append(info["Id"])
        lab.require(engine.info("container", name, optional=True) is None, "owned container remained")
    network = engine.info("network", prefix, optional=True)
    if network is not None:
        lab.require(network["Labels"].get(lab.LABEL) == prefix, "refusing unrelated network")
        engine.call("network", "rm", network["Id"])
        details["network"] = network["Id"]
    lab.require(engine.info("network", prefix, optional=True) is None, "owned network remained")
    lab.require(set(state["images"]) == set(IMAGE_ROLES), "unexpected recorded images")
    for role, image in state["images"].items():
        tag = image["tag"]
        lab.require(tag == f"{prefix}:{role}", "unexpected cleanup image tag")
        recorded = image.get("id")
        info = engine.info("image", tag, optional=True)
        target = recorded or (info["Id"] if info is not None else None)
        lab.require(target is None or IMAGE_ID.fullmatch(target), "unexpected cleanup image ID")
        if info is not None:
            verify_owned_image(state, info, target, tag)
        if target is not None:
            actual = engine.info("image", target, optional=True)
            if actual is not None:
                verify_owned_image(state, actual, target, tag)
                engine.call("image", "rm", target)
                details["images"].append(target)
            lab.require(engine.info("image", target, optional=True) is None, "exact owned image remained")
            details["verifiedAbsentImages"].append(target)
        lab.require(engine.info("image", tag, optional=True) is None, "owned image tag remained")
        details["verifiedAbsentImages"].append(tag)
    # A final successful daemon query prevents an unavailable engine from masquerading as absence.
    lab.require(engine.call("info", "--format", "{{json .OSType}}").strip() == b'"linux"',
                "local Linux engine verification failed after cleanup")
    return details

