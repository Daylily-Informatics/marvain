"""One-time IAM provisioning for the Virginia Marvain stack. No credential material."""
import json
import boto3

ACCOUNT = "670484050738"
REGION = "us-east-1"
IAM = f"arn:aws:iam::{ACCOUNT}"
SCOPE = f"{REGION}:{ACCOUNT}"
ROLE = "daylily-marvain-deployer"
BOUNDARY = IAM + ":policy/marvain4-prod-lambda-boundary"
PREFIX = "marvain4-prod"
REGIONAL = {"StringEquals": {"aws:RequestedRegion": REGION}}
CFN = {"ForAnyValue:StringEquals": {"aws:CalledVia": "cloudformation.amazonaws.com"}}
VIA = {**REGIONAL, **CFN}


def allow(actions, resources="*", condition=None):
    statement = dict(Effect="Allow", Action=actions.split(), Resource=resources)
    if condition:
        statement["Condition"] = condition
    return statement


def policy(*statements):
    return json.dumps(dict(Version="2012-10-17", Statement=statements), separators=(",", ":"))


def arn(service, path):
    return f"arn:aws:{service}:{SCOPE}:{path}"


secrets = arn("secretsmanager", "secret:marvain4-prod/*")
repo = arn("ecr", "repository/marvain4-prod-*")
bucket = "arn:aws:s3:::marvain4-prod-*"
roles = IAM + ":role/marvain4-prod-*"
builder = IAM + ":role/marvain4-prod-release-prerequisites-builder-role"
runtime = policy(
    allow("logs:CreateLogGroup logs:CreateLogStream logs:PutLogEvents xray:PutTraceSegments xray:PutTelemetryRecords "
          "ec2:CreateNetworkInterface ec2:DescribeNetworkInterfaces ec2:DescribeSubnets ec2:DeleteNetworkInterface "
          "ec2:AssignPrivateIpAddresses ec2:UnassignPrivateIpAddresses rekognition:DetectFaces rekognition:CompareFaces "
          "execute-api:ManageConnections cognito-idp:ListUsers ecr:GetAuthorizationToken", "*", REGIONAL),
    allow("secretsmanager:GetSecretValue secretsmanager:DescribeSecret", secrets),
    allow("s3:Get* s3:ListBucket s3:PutObject s3:DeleteObject", [bucket, bucket+"/*"]),
    allow("rds-data:* lambda:InvokeFunction sqs:* states:StartExecution states:DescribeExecution dynamodb:* "
          "ecr:BatchGetImage ecr:GetDownloadUrlForLayer ecr:BatchCheckLayerAvailability",
          [arn(s,p) for s,p in [("rds","cluster:marvain4-prod-*"),("lambda","function:marvain4-prod-*"),
           ("sqs","marvain4-prod-*"),("states","*:marvain4-prod-*"),("dynamodb","table/marvain4-prod-*")]]+[repo]),
    allow("sts:AssumeRole", builder),
    allow("ecr:BatchCheckLayerAvailability ecr:BatchGetImage ecr:InitiateLayerUpload ecr:UploadLayerPart "
          "ecr:CompleteLayerUpload ecr:PutImage", repo, {"ArnEquals":{"aws:PrincipalArn":builder}}),
    allow("ssm:UpdateInstanceInformation ssmmessages:Create*Channel ssmmessages:Open*Channel", "*",
          {"ArnEquals":{"aws:PrincipalArn":builder},**REGIONAL}),
)
operator = policy(
    allow("cloudformation:CreateStack cloudformation:UpdateStack cloudformation:Describe* cloudformation:ListStackResources "
          "cloudformation:CreateChangeSet cloudformation:ExecuteChangeSet cloudformation:GetTemplate cloudformation:DeleteChangeSet",
          [arn("cloudformation","stack/"+s+"/*") for s in (PREFIX,PREFIX+"-release-prerequisites",PREFIX+"-tapdb-bootstrap-network")]
          +["arn:aws:cloudformation:us-east-1:aws:transform/Serverless-2016-10-31"]),
    allow("cloudformation:GetTemplateSummary cloudformation:ValidateTemplate ec2:Describe* rds:Describe* "
          "secretsmanager:ListSecrets secretsmanager:GetRandomPassword ecr:GetAuthorizationToken "
          "lambda:ListEventSourceMappings", "*", REGIONAL),
    allow("ssm:GetParameter","arn:aws:ssm:us-east-1::parameter/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"),
    allow("secretsmanager:GetSecretValue", [arn("secretsmanager","secret:marvain-greenfield-tapdb-dev/"+s+"-??????") for s in ("openai","livekit")]),
    allow("secretsmanager:CreateSecret secretsmanager:PutSecretValue secretsmanager:GetSecretValue secretsmanager:UpdateSecret "
          "secretsmanager:TagResource secretsmanager:DescribeSecret", secrets),
    allow("secretsmanager:UpdateSecretVersionStage", arn("secretsmanager","secret:marvain4-prod/v4-bindings-??????")),
    allow("s3:GetObject s3:GetBucketLocation s3:ListBucket s3:PutObject", [bucket,bucket+"/*"]),
    allow("rds-data:*",arn("rds","cluster:marvain4-prod-*")),
    allow("cloudformation:DescribeStacks","arn:aws:cloudformation:us-east-1:670484050738:stack/marvain-greenfield-tapdb-dev/*"),
    allow("lambda:ListEventSourceMappings lambda:GetFunctionConfiguration lambda:GetEventSourceMapping", "*",REGIONAL),
    allow("cognito-idp:ListUsers cognito-idp:DescribeUserPool",arn("cognito-idp","userpool/*")),
    allow("ecs:Describe* ecs:UpdateService ecs:ListTasks logs:GetLogEvents logs:FilterLogEvents logs:DescribeLogStreams",
          [arn("ecs","service/marvain4-prod-*/*"),arn("ecs","cluster/marvain4-prod-*"),arn("logs","log-group:*marvain4-prod-*"),
           arn("logs","log-group:/aws/ecs/marvain4-prod/agent-worker/*")]),
    allow("ec2:StartInstances ec2:StopInstances",arn("ec2","instance/*"),
          {"StringEquals":{"ec2:ResourceTag/Name":PREFIX+"-release-prerequisites-builder"}}),
)
identity = policy(
    allow("iam:CreateServiceLinkedRole",IAM+":role/aws-service-role/*", {**CFN,"StringEquals":{"iam:AWSServiceName":["ecs.amazonaws.com","rds.amazonaws.com","elasticloadbalancing.amazonaws.com"]}}),
    allow("iam:CreateRole", roles, {**CFN,"StringEquals":{"iam:PermissionsBoundary":BOUNDARY}}),
    allow("iam:GetRole iam:TagRole iam:GetRolePolicy iam:ListRolePolicies iam:ListAttachedRolePolicies iam:PutRolePolicy "
          "iam:DeleteRolePolicy iam:DetachRolePolicy iam:DeleteRole",roles,CFN),
    allow("iam:AttachRolePolicy",roles,{**CFN,"ArnEquals":{"iam:PolicyARN":["arn:aws:iam::aws:policy/"+p for p in (
        "AmazonSSMManagedInstanceCore","service-role/AWSLambdaBasicExecutionRole","service-role/AWSLambdaVPCAccessExecutionRole",
        "service-role/AmazonECSTaskExecutionRolePolicy","service-role/AWSLambdaSQSQueueExecutionRole","AWSXrayWriteOnlyAccess")]}}),
    allow("iam:CreateInstanceProfile iam:GetInstanceProfile iam:AddRoleToInstanceProfile iam:TagInstanceProfile "
          "iam:RemoveRoleFromInstanceProfile iam:DeleteInstanceProfile", IAM+":instance-profile/marvain4-prod-*",CFN),
    allow("iam:PassRole",roles,{**CFN,"StringEquals":{"iam:PassedToService":[s+".amazonaws.com" for s in ("ec2","lambda","ecs-tasks","states")]}}),
)
infra = policy(
    allow("ec2:CreateVpc ec2:CreateSubnet ec2:ModifyVpcAttribute ec2:ModifySubnetAttribute ec2:CreateInternetGateway "
          "ec2:AttachInternetGateway ec2:CreateRouteTable ec2:CreateRoute ec2:AssociateRouteTable ec2:CreateSecurityGroup "
          "ec2:AuthorizeSecurityGroupIngress ec2:AuthorizeSecurityGroupEgress ec2:CreateTags ec2:ImportKeyPair ec2:RunInstances "
          "ec2:CreateVpcEndpoint ec2:AllocateAddress ec2:CreateNatGateway ec2:CreateVpcPeeringConnection ec2:AcceptVpcPeeringConnection "
          "ec2:RevokeSecurityGroupEgress ec2:AssociateAddress ec2:CreateNetworkInterface ec2:CreateNetworkInterfacePermission ec2:AssociateDhcpOptions "
          "ec2:CreateKeyPair ec2:ModifyVpcEndpoint ec2:Describe*", "*",VIA),
    allow("s3:*Bucket* s3:PutEncryptionConfiguration s3:GetEncryptionConfiguration s3:GetLifecycleConfiguration s3:PutLifecycleConfiguration",bucket,CFN),
    allow("ecr:CreateRepository ecr:DescribeRepositories ecr:TagResource ecr:GetRepositoryPolicy ecr:SetRepositoryPolicy "
          "ecr:ListTagsForResource ecr:GetLifecyclePolicy ecr:PutImageTagMutability",repo,VIA),
    allow("rds:CreateDB* rds:ModifyDB* rds:AddTagsToResource rds:ListTagsForResource",
          [arn("rds",s+":marvain4-prod-*") for s in ("cluster","db","subgrp")]+[arn("rds","*:default*")],VIA),
    allow("lambda:Create* lambda:Get* lambda:PublishLayerVersion lambda:List* lambda:AddPermission lambda:PublishVersion "
          "lambda:TagResource lambda:Update* lambda:RemovePermission lambda:DeleteEventSourceMapping "
          "apigateway:GET apigateway:POST apigateway:PUT apigateway:PATCH cognito-idp:Create* cognito-idp:Describe* "
          "cognito-idp:Get* cognito-idp:List* cognito-idp:TagResource cognito-idp:UpdateUserPoolClient "
          "ecs:Create* ecs:Describe* ecs:RegisterTaskDefinition ecs:TagResource ecs:List* ecs:UpdateService "
          "cloudwatch:PutDashboard cloudwatch:PutMetricAlarm cloudwatch:DescribeAlarms cloudwatch:GetDashboard cloudwatch:ListTagsForResource "
          "cloudwatch:TagResource logs:CreateLogGroup logs:DescribeLogGroups logs:PutRetentionPolicy logs:TagResource logs:ListTags* "
          "secretsmanager:ListSecretVersionIds", "*",VIA),
    allow("apigateway:TagResource", [
        "arn:aws:apigateway:us-east-1::/apis/djgvrj9560/stages*",
        "arn:aws:apigateway:us-east-1::/restapis/8k6cvhke5b/stages*",
    ], VIA),
    allow("ecr:BatchGetImage ecr:GetDownloadUrlForLayer ecr:BatchCheckLayerAvailability", repo, VIA),
    allow("events:Put* events:DescribeRule events:List* events:TagResource sqs:CreateQueue sqs:SetQueueAttributes sqs:Get* "
          "sqs:TagQueue sqs:List* dynamodb:CreateTable dynamodb:UpdateTimeToLive dynamodb:Describe* dynamodb:ListTagsOfResource "
          "dynamodb:TagResource states:CreateStateMachine states:DescribeStateMachine states:TagResource states:ListTagsForResource "
          "states:UpdateStateMachine",[arn(s,p+"marvain4-prod-*") for s,p in (("events","rule/"),("sqs",""),("dynamodb","table/"),("states","stateMachine:"))],VIA),
)


def builder_ssh_policy(instance_id):
    """Restrict the operator to SSH with the builder's existing host and user keys."""
    import re

    if not re.fullmatch(r"i-[0-9a-f]{17}", instance_id):
        raise ValueError("An exact release builder instance ID is required")
    return policy(
        allow("ssm:StartSession", [
            arn("ec2", "instance/" + instance_id),
            f"arn:aws:ssm:{REGION}::document/AWS-StartSSHSession",
        ]),
        allow("ssmmessages:OpenDataChannel", arn("ssm", "session/*"),
              {"StringEquals": {"ssm:resourceTag/aws:ssmmessages:session-id": "${aws:userid}"}}),
    )


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("operation",choices=["create","update","stages","builder-ssh"])
    parser.add_argument("--builder-instance-id")
    args = parser.parse_args()
    if (args.operation == "builder-ssh") != bool(args.builder_instance_id):
        parser.error("--builder-instance-id is required only for builder-ssh")
    session = boto3.Session(profile_name="daylily",region_name=REGION)
    if session.client("sts").get_caller_identity()["Account"] != ACCOUNT:
        raise SystemExit("Wrong AWS account")
    iam = session.client("iam")
    if args.operation == "builder-ssh":
        # The deployment role has exhausted its aggregate inline policy allowance.
        # Keep this grant separate from the stack permissions and scoped to one builder.
        grant = iam.create_policy(
            PolicyName=f"{ROLE}-ssh-{args.builder_instance_id}",
            PolicyDocument=builder_ssh_policy(args.builder_instance_id),
            Description="Marvain release builder SSH via Session Manager and the caller's own channel.",
        )
        iam.attach_role_policy(RoleName=ROLE, PolicyArn=grant["Policy"]["Arn"])
        raise SystemExit(0)
    if args.operation == "create":
        iam.create_policy(PolicyName=PREFIX+"-lambda-boundary",PolicyDocument=runtime)
        trust = policy(dict(Effect="Allow",Principal={"AWS":IAM+":user/daylily-service-2"},Action="sts:AssumeRole"))
        print(iam.create_role(RoleName=ROLE,AssumeRolePolicyDocument=trust)["Role"]["Arn"])
    for name,doc in [("MarvainOperator",operator),("MarvainStackIdentity",identity),("MarvainStackProvisioning",infra)]:
        if args.operation != "stages" or name == "MarvainStackProvisioning":
            iam.put_role_policy(RoleName=ROLE,PolicyName=name,PolicyDocument=doc)
