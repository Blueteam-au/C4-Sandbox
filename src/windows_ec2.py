"""Lifecycle and isolation checks for single-use Windows Server EC2 instances."""

from ipaddress import IPv4Address, IPv4Network
import re
import time

from botocore.exceptions import ClientError

from catalog import PRIVATE_LANS, require
from environments import CONFIG


POOL_TAG = "C4SandboxPool"
LEASE_TAG = "C4SandboxLease"
LEASE = re.compile(r"[0-9a-f]{32}")
PRIVATE = (*map(str, PRIVATE_LANS), "100.64.0.0/10", "169.254.0.0/16")


def rules(permissions):
    result = set()
    for rule in permissions:
        require(rule["IpProtocol"] in ("tcp", "udp") and rule["FromPort"] == rule["ToPort"]
                and not any(rule.get(key) for key in ("Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs")),
                "Unexpected guest security group rule.")
        for target in rule["IpRanges"]:
            result.add((rule["IpProtocol"], rule["FromPort"], target["CidrIp"]))
    return result


class Cloud:
    def __init__(self, ec2, controller, profile, config=CONFIG, *, edges=()):
        address = IPv4Address(controller)
        require(any(address in net for net in PRIVATE_LANS),
                "The controller needs a private IPv4 address.")
        self.ec2 = ec2
        self.controller = controller
        self.profile = profile
        windows = config["windows"]
        self.deployment = windows["deployment"]
        self.deployment_tag = windows["deployment_tag"]
        self.subnet = windows["subnet"]
        self.vpc_cidr = IPv4Network(windows["vpc_cidr"])
        self.group = windows["security_group"]
        self.port = windows["collector_port"]
        self.web = config["web"]
        self.denied = {*PRIVATE, *self.web["blocked_cidrs"], *(f"{IPv4Address(ip)}/32" for ip in edges)}
        self.image = windows["images"][profile.image]

    def check_image(self):
        approved = self.image
        images = self.ec2.describe_images(ImageIds=[approved["ami"]], Owners=["amazon"])["Images"]
        require(len(images) == 1, "Choose an Amazon-owned AMI.")
        image = images[0]
        require(image["State"] == "available" and image["Architecture"] == "x86_64"
                and image["PlatformDetails"] == "Windows" and image["UsageOperation"] == "RunInstances:0002"
                and re.fullmatch(re.escape(approved["name_prefix"]) + r"\d{4}\.\d\d\.\d\d", image["Name"]),
                "Expected an Amazon Windows Server Full Base license-included image.")
        disks = [item for item in image["BlockDeviceMappings"] if "Ebs" in item]
        require(len(disks) == 1 and disks[0]["DeviceName"] == image["RootDeviceName"]
                and disks[0]["Ebs"]["VolumeSize"] <= approved["disk_gib"], "Expected one EBS root disk.")
        spec, = self.ec2.describe_instance_types(InstanceTypes=[approved["instance_type"]])["InstanceTypes"]
        require(spec["VCpuInfo"]["DefaultVCpus"] == self.profile.vcpus[0]
                and spec["MemoryInfo"]["SizeInMiB"] == self.profile.memory_mib[0]
                and "x86_64" in spec["ProcessorInfo"]["SupportedArchitectures"],
                "The selected EC2 type does not match the Windows hardware profile.")
        return image["RootDeviceName"]

    def check_acl(self, vpc, peer, online):
        acls = self.ec2.describe_network_acls(Filters=[
            {"Name": "association.subnet-id", "Values": [self.subnet]}])["NetworkAcls"]
        require(len(acls) == 1 and acls[0]["VpcId"] == vpc and not acls[0]["IsDefault"],
                "A dedicated outbound network ACL is required.")
        outbound = [entry for entry in acls[0]["Entries"] if entry["Egress"]]
        denied = {e.get("CidrBlock") for e in outbound if e["RuleAction"] == "deny"
                  and e["Protocol"] == "-1" and e["RuleNumber"] < 1000}
        require(denied.issuperset(self.denied),
                "Private and reserved destinations must be denied ahead of Internet access.")
        allows = {e["RuleNumber"]: e for e in outbound if e["RuleAction"] == "allow"}
        require(set(allows) == ({10, 1000} if online else {10})
                and allows[10]["Protocol"] == "6" and allows[10].get("CidrBlock") == peer
                and allows[10].get("PortRange") == {"From": 1024, "To": 65535}
                and (not online or (allows[1000]["Protocol"] == "-1"
                                    and allows[1000].get("CidrBlock") == "0.0.0.0/0")),
                "Unexpected outbound ACL exception.")

    def check_network(self):
        subnet, = self.ec2.describe_subnets(SubnetIds=[self.subnet])["Subnets"]
        vpc = subnet["VpcId"]
        require(not subnet["MapPublicIpOnLaunch"] and not subnet.get("Ipv6CidrBlockAssociationSet"),
                "Guest subnet must be private and IPv4-only.")
        dns = self.ec2.describe_vpc_attribute(VpcId=vpc, Attribute="enableDnsSupport")
        require(not dns["EnableDnsSupport"]["Value"], "Disable the VPC resolver in the dedicated guest VPC.")
        self.network = IPv4Network(subnet["CidrBlock"])
        require(self.network == next(self.vpc_cidr.subnets()) and IPv4Address(self.controller) not in self.vpc_cidr,
                "The isolated guest subnet must match the configured VPC.")
        peer = self.controller + "/32"
        tables = self.ec2.describe_route_tables(Filters=[
            {"Name": "association.subnet-id", "Values": [self.subnet]}])["RouteTables"]
        require(len(tables) == 1, "The guest subnet needs a dedicated route table.")
        routes = [r for r in tables[0]["Routes"] if r.get("GatewayId") != "local"]
        online = self.profile.network == "web"
        self.check_acl(vpc, peer, online)
        require(len(routes) == (2 if online else 1) and all(r["State"] == "active" for r in routes)
                and any(r.get("DestinationCidrBlock") == peer and r.get("VpcPeeringConnectionId") for r in routes),
                "Expect only the private controller peering route and the configured web route.")
        allowed = set()
        if online:
            require(any(r.get("DestinationCidrBlock") == "0.0.0.0/0" and r.get("NatGatewayId") for r in routes),
                    "The web profile requires a private subnet with NAT.")
            allowed.update(("tcp", port, "0.0.0.0/0") for port in self.web["tcp_ports"])
            allowed.update((protocol, 53, ip + "/32") for protocol in ("tcp", "udp") for ip in self.web["dns"])
        group, = self.ec2.describe_security_groups(GroupIds=[self.group])["SecurityGroups"]
        require(group["VpcId"] == vpc and rules(group["IpPermissionsEgress"]) == allowed
                and rules(group["IpPermissions"]) == {("tcp", 3389, peer), ("tcp", self.port, peer)},
                "Guest security group differs from the configured network policy.")

    def check(self):
        self.check_network()
        return self.check_image()

    def launch(self, lease, user_data):
        require(LEASE.fullmatch(lease) and len(user_data.encode()) <= 16384, "Invalid EC2 bootstrap.")
        root = self.check()
        tags = [{"Key": self.deployment_tag, "Value": self.deployment},
                {"Key": POOL_TAG, "Value": self.group}, {"Key": LEASE_TAG, "Value": lease}]
        result = self.ec2.run_instances(
            ImageId=self.image["ami"], InstanceType=self.image["instance_type"],
            MinCount=1, MaxCount=1, ClientToken=lease,
            UserData=user_data, InstanceInitiatedShutdownBehavior="terminate",
            NetworkInterfaces=[dict(DeviceIndex=0, SubnetId=self.subnet, Groups=[self.group],
                                    AssociatePublicIpAddress=False, DeleteOnTermination=True)],
            MetadataOptions=dict(HttpTokens="required", HttpPutResponseHopLimit=1, HttpEndpoint="enabled",
                                 HttpProtocolIpv6="disabled", InstanceMetadataTags="disabled"),
            BlockDeviceMappings=[dict(DeviceName=root, Ebs=dict(Encrypted=True, DeleteOnTermination=True,
                                                               VolumeSize=self.image["disk_gib"], VolumeType="gp3"))],
            TagSpecifications=[dict(ResourceType=kind, Tags=tags) for kind in ("instance", "volume")],
        )
        instance, = result["Instances"]
        address = instance["PrivateIpAddress"]
        require(IPv4Address(address) in self.network, "The instance is outside the isolated subnet.")
        return instance["InstanceId"], address

    def seal(self, instance_id, address):
        """EC2Launch needs IMDS for user data. Remove it before transferring a file."""
        self.ec2.modify_instance_metadata_options(InstanceId=instance_id, HttpEndpoint="disabled")
        for _ in range(30):
            reservation, = self.ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            instance, = reservation["Instances"]
            require(instance["State"]["Name"] == "running" and instance["ImageId"] == self.image["ami"]
                    and instance["SubnetId"] == self.subnet and instance["PrivateIpAddress"] == address
                    and not instance.get("PublicIpAddress") and not instance.get("IamInstanceProfile")
                    and [g["GroupId"] for g in instance["SecurityGroups"]] == [self.group],
                    "Unexpected guest configuration.")
            metadata = instance["MetadataOptions"]
            if metadata["State"] == "applied" and metadata["HttpEndpoint"] == "disabled":
                return
            time.sleep(1)
        raise TimeoutError("Guest metadata endpoint did not close.")

    def owned(self, lease=None):
        filters = [{"Name": "tag:" + POOL_TAG, "Values": [self.group]},
                   {"Name": "tag:" + self.deployment_tag, "Values": [self.deployment]},
                   {"Name": "subnet-id", "Values": [self.subnet]},
                   {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
        if lease:
            filters.append({"Name": "client-token", "Values": [lease]})
        for page in self.ec2.get_paginator("describe_instances").paginate(Filters=filters):
            for reservation in page["Reservations"]:
                for vm in reservation["Instances"]:
                    tags = {t["Key"]: t["Value"] for t in vm.get("Tags", [])}
                    token = tags.get(LEASE_TAG, "")
                    if (tags.get(self.deployment_tag) == self.deployment and tags.get(POOL_TAG) == self.group
                            and LEASE.fullmatch(token)
                            and vm.get("ClientToken") == token and (lease is None or lease == token)
                            and vm["SubnetId"] == self.subnet
                            and [g["GroupId"] for g in vm["SecurityGroups"]] == [self.group]):
                        yield vm["InstanceId"]

    def terminate(self, instance_id):
        for attempt in range(4):
            try:
                self.ec2.terminate_instances(InstanceIds=[instance_id])
                self.ec2.get_waiter("instance_terminated").wait(
                    InstanceIds=[instance_id], WaiterConfig={"Delay": 5, "MaxAttempts": 36})
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound" or attempt == 3:
                    raise
                time.sleep(2 ** attempt)

    def reconcile(self, lease=None):
        # This pool belongs to a single controller. On restart, nothing can reconnect
        # to the old in-memory broker. Also handle a lost RunInstances response.
        instances = list(self.owned(lease))
        if lease:
            # EC2 can take a few seconds to expose an accepted request to
            # DescribeInstances. Never issue another RunInstances for recovery.
            for delay in (1, 2, 4, 8):
                if instances:
                    break
                time.sleep(delay)
                instances = list(self.owned(lease))
        for instance_id in instances:
            self.terminate(instance_id)
