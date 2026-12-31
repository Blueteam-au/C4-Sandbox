"""Windows admission, EC2 API shapes and lifecycle tests. Never contact AWS."""

import asyncio
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import shutil
import subprocess
import threading
import unittest
from unittest.mock import AsyncMock, Mock, patch

from botocore.session import get_session
from botocore.validate import validate_parameters

import desktop
from environments import CONFIG, MAX_FILE, catalog
from jobs import Pool
import windows
from windows_ec2 import Cloud, LEASE_TAG, POOL_TAG

PROFILE = "windows-server-2025"
INSTANCE = "i-0123456789abcdef0"
LEASE = "a" * 32
ADDRESS = "10.239.0.5"
CONTROL = "10.20.0.15"
AMI = "ami-0123456789abcdef0"
SUBNET = "subnet-0123456789abcdef0"
GROUP = "sg-0123456789abcdef0"


def permission(port, network, protocol="tcp"):
    return dict(IpProtocol=protocol, FromPort=port, ToPort=port, IpRanges=[dict(CidrIp=network)])


def fixture():
    config = deepcopy(CONFIG)
    config["windows"].update(workers=1, deployment="demo", deployment_tag="ExampleDeployment",
                             role_arn="arn:aws:iam::123456789012:role/C4Guest",
                             subnet=SUBNET, security_group=GROUP)
    config["windows"]["images"]["server-2025"]["ami"] = AMI
    profile = catalog(config)[PROFILE]
    ec2 = Mock()
    ec2.describe_images.return_value = dict(Images=[
        dict(State="available", Architecture="x86_64", PlatformDetails="Windows",
             UsageOperation="RunInstances:0002", Name="Windows_Server-2025-English-Full-Base-2026.01.01",
             RootDeviceName="/dev/sda1", BlockDeviceMappings=[dict(DeviceName="/dev/sda1", Ebs=dict(VolumeSize=30))])])
    ec2.describe_instance_types.return_value = dict(InstanceTypes=[
        dict(VCpuInfo=dict(DefaultVCpus=2), MemoryInfo=dict(SizeInMiB=8192),
             ProcessorInfo=dict(SupportedArchitectures=["x86_64"]))])
    ec2.describe_subnets.return_value = dict(Subnets=[
        dict(VpcId="vpc-fixture", CidrBlock="10.239.0.0/24", MapPublicIpOnLaunch=False)])
    ec2.describe_vpc_attribute.return_value = dict(EnableDnsSupport=dict(Value=False))
    entries = [dict(Egress=True, Protocol="-1", RuleAction="deny", CidrBlock=network, RuleNumber=100+i)
               for i, network in enumerate(("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                            "100.64.0.0/10", "169.254.0.0/16"))]
    entries.extend([dict(Egress=True, Protocol="6", RuleAction="allow", CidrBlock=CONTROL + "/32",
                         RuleNumber=10, PortRange={"From": 1024, "To": 65535}),
                    dict(Egress=True, Protocol="-1", RuleAction="allow", CidrBlock="0.0.0.0/0", RuleNumber=1000)])
    ec2.describe_network_acls.return_value = dict(NetworkAcls=[
        dict(VpcId="vpc-fixture", IsDefault=False, Entries=entries)])
    ec2.describe_route_tables.return_value = dict(RouteTables=[dict(Routes=[
        dict(GatewayId="local"), dict(DestinationCidrBlock=CONTROL + "/32", VpcPeeringConnectionId="pcx", State="active"),
        dict(DestinationCidrBlock="0.0.0.0/0", NatGatewayId="nat", State="active")])])
    egress = [permission(port, "0.0.0.0/0") for port in (80, 443)]
    egress.extend(permission(53, ip + "/32", protocol) for ip in config["web"]["dns"] for protocol in ("udp", "tcp"))
    ec2.describe_security_groups.return_value = dict(SecurityGroups=[
        dict(VpcId="vpc-fixture", IpPermissionsEgress=egress,
             IpPermissions=[permission(port, CONTROL + "/32") for port in (3389, 9444)])])
    vm = dict(InstanceId=INSTANCE, PrivateIpAddress=ADDRESS, ImageId=AMI, SubnetId=SUBNET,
              SecurityGroups=[dict(GroupId=GROUP)], State=dict(Name="running"), ClientToken=LEASE,
              MetadataOptions=dict(HttpEndpoint="disabled", State="applied"),
              Tags=[dict(Key=LEASE_TAG, Value=LEASE), dict(Key=POOL_TAG, Value=GROUP),
                    dict(Key="ExampleDeployment", Value="demo")])
    ec2.run_instances.return_value = dict(Instances=[vm])
    ec2.describe_instances.return_value = dict(Reservations=[dict(Instances=[vm])])
    return Cloud(ec2, CONTROL, profile, config), vm


class WindowsInfrastructureTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell is required to run the event translator")
    def test_powershell_translates_only_the_analysts_audit_events(self):
        cloud, _ = fixture()
        job = Pool().submit("operator", "example", "inspect", b"fixture", 0, PROFILE)
        script = (Path(__file__).parent.parent / "guest" / "windows.ps1").read_text()
        data = windows.bootstrap(script, cloud, job.settings, "public-certificate", LEASE, ["10.0.0.0/8"])
        rendered = data.split("<powershell>")[1].split("</powershell>")[0]
        test = Path(__file__).with_name("audit.ps1")
        records = subprocess.check_output(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(test)],
                                          input=rendered, text=True, timeout=20)
        job.ready(1)
        for record in records.splitlines():
            job.observe(record, 2)
        self.assertFalse(job.gap)
        self.assertEqual([event["event_id"] for event in job.events], [4688, 4663, 5156, 5157])
        self.assertEqual(job.events[0]["parent"], 32)
        self.assertTrue(all(event["pid"] == 128 for event in job.events))
        self.assertEqual(job.events[1]["target"], r"C:\Sandbox\notes.txt")
        self.assertEqual(job.events[-1]["target"], "192.0.2.1:8080")

    def test_native_launch_parameters_and_cleanup(self):
        cloud, vm = fixture()
        api = cloud.ec2
        self.assertEqual(cloud.launch(LEASE, "public bootstrap"), (INSTANCE, ADDRESS))
        api.describe_images.assert_called_once_with(ImageIds=[AMI], Owners=["amazon"])
        request = api.run_instances.call_args.kwargs
        self.assertEqual(request["InstanceInitiatedShutdownBehavior"], "terminate")
        self.assertEqual(request["ClientToken"], LEASE)
        for resource in request["TagSpecifications"]:
            self.assertIn(dict(Key="ExampleDeployment", Value="demo"), resource["Tags"])
        self.assertEqual(request["MetadataOptions"]["HttpTokens"], "required")
        self.assertEqual(request["ImageId"], AMI)
        self.assertNotIn("KeyName", request)
        self.assertNotIn("IamInstanceProfile", request)
        self.assertFalse(request["NetworkInterfaces"][0]["AssociatePublicIpAddress"])
        disk = request["BlockDeviceMappings"][0]["Ebs"]
        self.assertTrue(disk["DeleteOnTermination"] and disk["Encrypted"])
        cloud.seal(INSTANCE, ADDRESS)
        api.modify_instance_metadata_options.assert_called_once_with(InstanceId=INSTANCE, HttpEndpoint="disabled")
        cloud.terminate(INSTANCE)
        api.get_waiter.assert_called_once_with("instance_terminated")
        model = get_session().get_service_model("ec2")
        for method, operation in [("run_instances", "RunInstances"), ("describe_images", "DescribeImages"),
                                  ("describe_network_acls", "DescribeNetworkAcls"),
                                  ("describe_instance_types", "DescribeInstanceTypes"),
                                  ("modify_instance_metadata_options", "ModifyInstanceMetadataOptions"),
                                  ("describe_instances", "DescribeInstances"),
                                  ("terminate_instances", "TerminateInstances")]:
            validate_parameters(getattr(api, method).call_args.kwargs, model.operation_model(operation).input_shape)
        for field in ("PublicIpAddress", "IamInstanceProfile"):
            vm[field] = "unexpected"
            with self.assertRaises(ValueError):
                cloud.seal(INSTANCE, ADDRESS)
            del vm[field]

    def test_reject_wrong_license_image_size_and_unsafe_routes(self):
        for field, key, value in [
            ("describe_images", "Images", {"UsageOperation": "RunInstances:0800"}),
            ("describe_images", "Images", {"Name": "Windows_Server-2025-English-Core-Base-2026.01.01"}),
            ("describe_instance_types", "InstanceTypes", {"MemoryInfo": {"SizeInMiB": 1024}}),
            ("describe_subnets", "Subnets", {"MapPublicIpOnLaunch": True}),
            ("describe_subnets", "Subnets", {"CidrBlock": "10.20.10.0/24"}),
            ("describe_network_acls", "NetworkAcls", {"IsDefault": True}),
            ("describe_security_groups", "SecurityGroups", {"IpPermissions": [permission(3389, "0.0.0.0/0")]}),
            ("describe_security_groups", "SecurityGroups", {"IpPermissionsEgress": [permission(53, "0.0.0.0/0")]}),
            ("describe_route_tables", "RouteTables", {"Routes": [dict(GatewayId="igw-fixture", State="active")]}),
        ]:
            cloud, _ = fixture()
            getattr(cloud.ec2, field).return_value[key][0].update(value)
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                cloud.launch(LEASE, "bootstrap")
            cloud.ec2.run_instances.assert_not_called()

    def test_offline_profile_requires_no_nat_and_zero_egress(self):
        cloud, _ = fixture()
        cloud.profile = replace(cloud.profile, network="offline")
        with self.assertRaises(ValueError):
            cloud.check()
        cloud.ec2.describe_route_tables.return_value["RouteTables"][0]["Routes"].pop()
        cloud.ec2.describe_security_groups.return_value["SecurityGroups"][0]["IpPermissionsEgress"] = []
        with self.assertRaisesRegex(ValueError, "ACL exception"):
            cloud.check()
        cloud.ec2.describe_network_acls.return_value["NetworkAcls"][0]["Entries"].pop()
        self.assertEqual(cloud.check(), "/dev/sda1")

    def test_deny_rules_must_precede_web_and_cannot_be_overridden(self):
        for change in [dict(RuleNumber=1001), dict(Protocol="6"), dict(RuleAction="allow")]:
            cloud, _ = fixture()
            cloud.ec2.describe_network_acls.return_value["NetworkAcls"][0]["Entries"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                cloud.check()
        cloud, _ = fixture()
        cloud.denied.add("192.0.2.49/32")
        with self.assertRaisesRegex(ValueError, "destinations"):
            cloud.check()

    @patch("windows_ec2.time.sleep")
    def test_delayed_discovery_after_lost_response(self, sleep):
        cloud, vm = fixture()
        cloud.ec2.get_paginator.return_value.paginate.side_effect = [
            [], [], [dict(Reservations=[dict(Instances=[vm])])]]
        cloud.reconcile(LEASE)
        self.assertEqual(sleep.call_count, 2)
        cloud.ec2.run_instances.assert_not_called()
        cloud.ec2.terminate_instances.assert_called_once_with(InstanceIds=[INSTANCE])

    def test_reconcile_only_matching_instance_and_lease(self):
        cloud, vm = fixture()
        others = [vm | change for change in [dict(Tags=vm["Tags"][:2]), dict(ClientToken="b" * 32), dict(SubnetId="other"),
                                             dict(SecurityGroups=[dict(GroupId="other")])]]
        cloud.ec2.get_paginator.return_value.paginate.return_value = [
            dict(Reservations=[dict(Instances=[*others, vm])])]
        cloud.reconcile(LEASE)
        cloud.ec2.terminate_instances.assert_called_once_with(InstanceIds=[INSTANCE])

    def test_bootstrap_has_no_upload_or_private_credentials(self):
        cloud, _ = fixture()
        job = Pool().submit("operator", "private-name", "inspect", b"private-bytes", 0, PROFILE)
        script = (Path(__file__).parent.parent / "guest" / "windows.ps1").read_text()
        message = windows.bootstrap(script, cloud, job.settings, "public-certificate", LEASE, ["10.0.0.0/8"])
        self.assertLessEqual(len(message.encode()), 16384)
        self.assertIn(str(MAX_FILE), message)
        self.assertIn("public-certificate", message)
        self.assertNotRegex(message, "@[A-Z_]+@|private-name|private-bytes|PRIVATE KEY")
        display, rdp = desktop.commands(Path("/relay/task"), job.settings.resolution, "1" * 64)
        self.assertIn("/from-stdin:force", rdp)
        self.assertIn("/sec:nla", rdp)
        self.assertIn("-clipboard", rdp)
        self.assertNotRegex(" ".join(rdp), "/p:|/drive:|/cert:ignore")
        self.assertEqual(display[display.index("-rfbport") + 1], "-1")


class LifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def test_old_leases_are_reclaimed_before_startup_network_checks(self):
        cloud = Mock()
        with patch.dict(windows.WINDOWS, workers=1), patch.dict(windows.os.environ, C4_PRIVATE_IP=CONTROL,
                C4_DENY_IPS="192.0.2.49"), patch.object(windows, "client"), patch.object(windows, "Cloud", return_value=cloud), \
                patch.object(windows.Path, "read_text", return_value="fixture"), \
                patch.object(windows, "excluded", side_effect=OSError("DNS offline")):
            with self.assertRaisesRegex(OSError, "DNS offline"):
                await windows.main(Path("/unused"))
        cloud.reconcile.assert_called_once_with()
        cloud.launch.assert_not_called()

    async def test_cancel_mid_launch_still_terminates_the_exact_instance(self):
        cloud = Mock()
        started, finish = threading.Event(), threading.Event()

        def launch(*args):
            started.set()
            finish.wait(4)
            return INSTANCE, ADDRESS

        async def run():
            async with windows.instance(cloud, LEASE, "script"):
                self.fail("Cancelled analysis must not start the desktop.")

        cloud.launch.side_effect = launch
        task = asyncio.create_task(run())
        self.assertTrue(await asyncio.to_thread(started.wait, 2))
        task.cancel()
        finish.set()
        with self.assertRaises(asyncio.CancelledError):
            await task
        cloud.terminate.assert_called_once_with(INSTANCE)

    async def test_lost_response_and_unconfirmed_cleanup(self):
        cloud = Mock()
        cloud.launch.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            async with windows.instance(cloud, LEASE, "script"):
                self.fail("Launch unexpectedly succeeded")
        cloud.reconcile.assert_called_once_with(LEASE)
        cloud.reconcile.side_effect = OSError
        with self.assertRaises(windows.CleanupFailed):
            async with windows.instance(cloud, LEASE, "script"):
                self.fail("Launch unexpectedly succeeded")

    async def test_file_only_after_sealing_and_only_for_matching_guest(self):
        cloud, _ = fixture()
        settings = Pool().submit("user", "upload", "inspect", b"file", 0, PROFILE).settings
        for accepted in ("wrong-lease", "unsealed", "ready"):
            reader, writer, viewer = asyncio.StreamReader(), Mock(drain=AsyncMock()), Mock(drain=AsyncMock())
            reader.feed_data(((LEASE if accepted != "wrong-lease" else "x") + "\nC4_RDP " + "a"*64 + "\n").encode())
            cloud.seal = Mock(side_effect=ValueError if accepted == "unsealed" else None)
            with patch.object(windows, "connect_collector", AsyncMock(return_value=(reader, writer))):
                call = windows.provision(cloud, INSTANCE, ADDRESS, LEASE, b"file", settings, None, viewer)
                if accepted == "ready":
                    await call
                    self.assertEqual(writer.write.call_args.args[0], b"file")
                    ticket = json.loads(viewer.write.call_args.args[0])
                    self.assertEqual(len(ticket["password"]), 36)
                    self.assertEqual(ticket["lease"], LEASE)
                else:
                    with self.assertRaises(ValueError):
                        await call
                    writer.write.assert_not_called()
                    viewer.write.assert_not_called()
                    writer.close.assert_called_once()
