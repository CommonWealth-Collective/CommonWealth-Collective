import json
from pathlib import Path
from copy import deepcopy

def ref(name): return {"Ref":name}
def sub(s): return {"Fn::Sub":s}
def attr(name, attribute): return {"Fn::GetAtt":[name,attribute]}
def eq(a,b): return {"Fn::Equals":[a,b]}
def iff(cond, yes, no): return {"Fn::If":[cond,yes,no]}
def context(why,must): return {"com.aws.cloudformation.Context":{"why":why,"must":must}}
def resource(kind, props, why, must, **extra):
    return {"Type":kind,"Metadata":context(why,must),"Properties":props,**extra}

def policy(actions, res, **conditions):
    item={"Effect":"Allow","Action":actions,"Resource":res}
    if conditions: item["Condition"]=conditions
    return item

def trust(service, condition=None):
    statement={"Effect":"Allow","Principal":{"Service":service},"Action":"sts:AssumeRole"}
    if condition: statement["Condition"]=condition
    return {"Version":"2012-10-17","Statement":[statement]}

def role(service, statements, why, must, condition=None):
    return resource("AWS::IAM::Role",{"AssumeRolePolicyDocument":trust(service,condition),
        "Policies":[{"PolicyName":"NarrowAccess","PolicyDocument":{"Version":"2012-10-17","Statement":statements}}]},why,must)

def log_group(name):
    return resource("AWS::Logs::LogGroup",{"LogGroupName":sub("/aws/lambda/${AWS::StackName}-"+name),"RetentionInDays":30},
        "Operational error counts without message content.","Never emit received email headers or bodies.")

def logs(name):
    return policy(["logs:CreateLogStream","logs:PutLogEvents"],
        sub("arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:/aws/lambda/${AWS::StackName}-"+name+":*"))

def alarm(desc, namespace, metric, dimension_name, dimension_value, threshold=1, period=300, statistic="Maximum"):
    return resource("AWS::CloudWatch::Alarm",{"AlarmDescription":desc,"Namespace":namespace,"MetricName":metric,
        "Dimensions":[{"Name":dimension_name,"Value":dimension_value}],"Threshold":threshold,"ComparisonOperator":"GreaterThanOrEqualToThreshold",
        "EvaluationPeriods":1,"Period":period,"Statistic":statistic,"TreatMissingData":"notBreaching",
        "AlarmActions":iff("HasAlarmTopic",[ref("AlarmTopicArn")],ref("AWS::NoValue"))},
        "Expose forwarding failures and backlog for intervention.","Wire an authorized operational alarm destination or actively monitor before enabling.")

rule_arn=sub("arn:${AWS::Partition}:ses:${AWS::Region}:${AWS::AccountId}:receipt-rule-set/${RuleSetName}:receipt-rule/${RuleName}")
archive=sub("arn:${AWS::Partition}:s3:::${ArchiveBucket}/org-mail/*")
identity=sub("arn:${AWS::Partition}:ses:${AWS::Region}:${AWS::AccountId}:identity/commonwealthcollective.org")
destination_identity=sub("arn:${AWS::Partition}:ses:${AWS::Region}:${AWS::AccountId}:identity/chase@ckcameron.net")
config_arn=sub("arn:${AWS::Partition}:ses:${AWS::Region}:${AWS::AccountId}:configuration-set/${ForwardConfiguration}")
template={"AWSTemplateFormatVersion":"2010-09-09","Description":"CommonWealth Collective .org exact-domain private archive and catch-all forwarding. Retains existing .website SES receipt rule and S3 bucket; no DNS or published domain changes. Disabled initially for controlled acceptance testing.",
    "Metadata":{"AWSToolsMetrics":{"AWSAgentToolkit":"aws-cloudformation@4"}},
    "Parameters":{
        "OverrideAlias":{"Type":"String","Default":"","AllowedPattern":r"^(|[A-Za-z0-9._+-]+@commonwealthcollective\.org)$","Description":"Exact inbound alias; empty disables the alternate route."},
        "OverrideDestination":{"Type":"String","Default":"","NoEcho":True,"AllowedPattern":r"^(|[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$","Description":"Private, independently verified external destination; empty disables the alternate route."},
        "ArchiveBucket":{"Type":"String","Default":"cw-inbound-915361877680-us-west-2","AllowedPattern":"cw-inbound-915361877680-us-west-2"},
        "RuleSetName":{"Type":"String","Default":"cw-website-inbound","AllowedValues":["cw-website-inbound"]},
        "RuleName":{"Type":"String","Default":"cw-org-catchall","AllowedValues":["cw-org-catchall"]},
        "AfterExistingRule":{"Type":"String","Default":"cw-website-archive","AllowedValues":["cw-website-archive"]},
        "EnableRule":{"Type":"String","Default":"false","AllowedValues":["true","false"]},
        "ArchiveKmsKeyArn":{"Type":"String","Default":"","Description":"Only if existing S3 bucket default encryption is SSE-KMS; ARN of existing CMK, key policy must also allow the roles."},
        "AlarmTopicArn":{"Type":"String","Default":"","Description":"Existing authorized operational SNS topic ARN, same region; otherwise alarms remain visible in CloudWatch."}},
    "Conditions":{"HasOverride":{"Fn::And":[{"Fn::Not":[eq(ref("OverrideAlias"),"")]},{"Fn::Not":[eq(ref("OverrideDestination"),"")]}]},"EnableCatchall":eq(ref("EnableRule"),"true"),"HasArchiveKms":{"Fn::Not":[eq(ref("ArchiveKmsKeyArn"),"")]},
        "HasAlarmTopic":{"Fn::Not":[eq(ref("AlarmTopicArn"),"")]}},
    "Resources":{},"Outputs":{}}
R=template["Resources"]
R["IngressFailureQueue"]=resource("AWS::SQS::Queue",{"SqsManagedSseEnabled":True,"MessageRetentionPeriod":1209600},
    "Retains failed asynchronous Lambda submissions for 14 days.","Standard queue required for Lambda async failure destination; encrypted and retained.",DeletionPolicy="Retain",UpdateReplacePolicy="Retain")
R["WorkerFailureQueue"]=resource("AWS::SQS::Queue",{"QueueName":sub("${AWS::StackName}-worker-failure.fifo"),"FifoQueue":True,
    "ContentBasedDeduplication":False,"SqsManagedSseEnabled":True,"MessageRetentionPeriod":1209600,
    "RedriveAllowPolicy":{"redrivePermission":"byQueue","sourceQueueArns":[sub("arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:${AWS::StackName}-work.fifo")]}},
    "Retains unsuccessful FIFO forwarding attempts for 14 days.","FIFO type matches source; only exact source queue can use as DLQ; encrypted and retained.",DeletionPolicy="Retain",UpdateReplacePolicy="Retain")
R["WorkQueue"]=resource("AWS::SQS::Queue",{"QueueName":sub("${AWS::StackName}-work.fifo"),"FifoQueue":True,"ContentBasedDeduplication":False,
    "SqsManagedSseEnabled":True,"MessageRetentionPeriod":1209600,"VisibilityTimeout":900,
    "RedrivePolicy":{"deadLetterTargetArn":attr("WorkerFailureQueue","Arn"),"maxReceiveCount":100}},
    "Buffers quota throttles and serializes worker calls through the sole FIFO group without reservation.","Never purge; encrypted; fixed group and stable inbound-ID dedup; 15-minute visibility; retain on deletion.",DeletionPolicy="Retain",UpdateReplacePolicy="Retain")
R["DedupeTable"]=resource("AWS::DynamoDB::Table",{"BillingMode":"PAY_PER_REQUEST","AttributeDefinitions":[{"AttributeName":"MessageId","AttributeType":"S"}],
    "KeySchema":[{"AttributeName":"MessageId","KeyType":"HASH"}],"SSESpecification":{"SSEEnabled":True},"DeletionProtectionEnabled":True},
    "Records SES acceptance by stable inbound ID; no email bodies or addresses stored.","Post-acceptance marker only; retain for replay safety.",DeletionPolicy="Retain",UpdateReplacePolicy="Retain")
R["ArchiveRole"]=role("ses.amazonaws.com",[policy(["s3:PutObject"],archive),iff("HasArchiveKms",
    policy(["kms:GenerateDataKey"],ref("ArchiveKmsKeyArn"),StringEquals={"kms:ViaService":sub("s3.${AWS::Region}.${AWS::URLSuffix}")}),ref("AWS::NoValue"))],
    "SES can archive only exact .org prefix within existing protected bucket.","Do not replace existing S3 bucket policy; no old mail-prefix access.",
    {"StringEquals":{"AWS:SourceAccount":ref("AWS::AccountId"),"AWS:SourceArn":rule_arn}})
R["IngestLogs"]=log_group("ingest")
R["WorkerLogs"]=log_group("worker")
R["IngestRole"]=role("lambda.amazonaws.com",[logs("ingest"),policy(["sqs:SendMessage"],[attr("WorkQueue","Arn"),attr("IngressFailureQueue","Arn")])],
    "Enqueue durable metadata; service retains failed asynchronous request records.","No mail-read, SES send or arbitrary queue access.")
R["ForwardConfiguration"]=resource("AWS::SES::ConfigurationSet",{"Name":sub("${AWS::StackName}-forward"),"DeliveryOptions":{"TlsPolicy":"REQUIRE"}},
    "Separate delivery monitoring from existing domain mail.","No open/click tracking.")
R["ForwardDeliveryMetrics"]=resource("AWS::SES::ConfigurationSetEventDestination",{"ConfigurationSetName":ref("ForwardConfiguration"),
    "EventDestination":{"Name":"delivery-outcome-metrics","Enabled":True,"MatchingEventTypes":["SEND","DELIVERY","BOUNCE","COMPLAINT","REJECT","DELIVERY_DELAY"],
        "CloudWatchDestination":{"DimensionConfigurations":[{"DimensionName":"ForwardingRule","DimensionValueSource":"messageTag","DefaultDimensionValue":"cw-org"}]}}},
    "Track asynchronous delivery outcomes without recipient/header detail in metrics.","Alarm on bounce/reject/complaint/delay; SES acceptance is not inbox delivery.")
R["WorkerRole"]=role("lambda.amazonaws.com",[logs("worker"),
    policy(["sqs:ReceiveMessage","sqs:DeleteMessage","sqs:GetQueueAttributes"],attr("WorkQueue","Arn")),
    policy(["s3:GetObject"],archive),
    iff("HasArchiveKms",policy(["kms:Decrypt"],ref("ArchiveKmsKeyArn"),StringEquals={"kms:ViaService":sub("s3.${AWS::Region}.${AWS::URLSuffix}")}),ref("AWS::NoValue")),
    policy(["dynamodb:GetItem","dynamodb:PutItem"],attr("DedupeTable","Arn")),
    policy(["ses:SendEmail"],[identity,destination_identity,config_arn],
        StringEquals={"ses:FromAddress":"forwarder@commonwealthcollective.org"},
        StringEqualsIfExists={"ses:FeedbackAddress":"chase@ckcameron.net"},
        **{"ForAllValues:StringEquals":{"ses:Recipients":["chase@ckcameron.net"]},"Null":{"ses:Recipients":"false"}}),
    iff("HasOverride",policy(["ses:SendEmail"],[identity,sub("arn:${AWS::Partition}:ses:${AWS::Region}:${AWS::AccountId}:identity/${OverrideDestination}"),config_arn],
        StringEquals={"ses:FromAddress":"forwarder@commonwealthcollective.org"},
        StringEqualsIfExists={"ses:FeedbackAddress":ref("OverrideDestination")},
        **{"ForAllValues:StringEquals":{"ses:Recipients":[ref("OverrideDestination")]},"Null":{"ses:Recipients":"false"}}),ref("AWS::NoValue"))],
    "Read only archived .org messages, send only to fixed, verified recipient routes.","Never allow arbitrary addresses, S3 delete, public links, or additional identities.")
R["Ingest"]=resource("AWS::Lambda::Function",{"FunctionName":sub("${AWS::StackName}-ingest"),"Runtime":"python3.12","Handler":"index.handler","Timeout":30,"MemorySize":128,
    "Role":attr("IngestRole","Arn"),"Code":{"ZipFile":Path("ingest.py").read_text()},"Environment":{"Variables":{"WORK_QUEUE_URL":ref("WorkQueue")}}},
    "Convert exact SES receipt envelope metadata into durable queue work.","No content logging and no send action.",DependsOn=["IngestLogs"])
R["IngestAsyncFailure"]=resource("AWS::Lambda::EventInvokeConfig",{"FunctionName":ref("Ingest"),"Qualifier":"$LATEST","MaximumEventAgeInSeconds":21600,
    "MaximumRetryAttempts":2,"DestinationConfig":{"OnFailure":{"Destination":attr("IngressFailureQueue","Arn")}}},
    "Durably retain async ingest events after retry exhaustion.","Queue is private/encrypted; alarm if destination fails.")
R["Worker"]=resource("AWS::Lambda::Function",{"FunctionName":sub("${AWS::StackName}-worker"),"Runtime":"python3.12","Handler":"index.handler","Timeout":60,"MemorySize":512,
    "Role":attr("WorkerRole","Arn"),"Code":{"ZipFile":Path("worker.py").read_text()},
    "Environment":{"Variables":{"ARCHIVE_BUCKET":ref("ArchiveBucket"),"DEDUPE_TABLE":ref("DedupeTable"),"CONFIGURATION_SET":ref("ForwardConfiguration"),"OVERRIDE_ALIAS":iff("HasOverride",ref("OverrideAlias"),""),"OVERRIDE_DESTINATION":iff("HasOverride",ref("OverrideDestination"),"")}}},
    "FIFO single-group worker re-envelopes original MIME from fixed .org sender and forwards to fixed inboxes using exact envelope alias.","No reserved concurrency; fixed FIFO group serializes sends. Respect 1/s sandbox max; original data retained.",DependsOn=["WorkerLogs","ForwardDeliveryMetrics"])
R["WorkerMapping"]=resource("AWS::Lambda::EventSourceMapping",{"EventSourceArn":attr("WorkQueue","Arn"),"FunctionName":ref("Worker"),"BatchSize":1,"Enabled":True,
    "FunctionResponseTypes":["ReportBatchItemFailures"]},
    "Only acknowledge successful or previously processed work.","Failures retry then DLQ; no silent acknowledgments.")
R["AllowSesInvoke"]=resource("AWS::Lambda::Permission",{"Action":"lambda:InvokeFunction","FunctionName":ref("Ingest"),"Principal":"ses.amazonaws.com",
    "SourceAccount":ref("AWS::AccountId"),"SourceArn":rule_arn},
    "Allow only this exact receipt rule to invoke metadata ingest.","No arbitrary SES or cross-account invocation.")
R["Catchall"]=resource("AWS::SES::ReceiptRule",{"RuleSetName":ref("RuleSetName"),"After":ref("AfterExistingRule"),
    "Rule":{"Name":ref("RuleName"),"Enabled":iff("EnableCatchall",True,False),"Recipients":["commonwealthcollective.org"],"ScanEnabled":True,"TlsPolicy":"Require",
        "Actions":[{"S3Action":{"BucketName":ref("ArchiveBucket"),"ObjectKeyPrefix":"org-mail/","IamRoleArn":attr("ArchiveRole","Arn")}},
            {"LambdaAction":{"FunctionArn":attr("Ingest","Arn"),"InvocationType":"Event"}}]}},
    "Catch exactly every .org local-part; archive first, then enqueue.","Keep old .website rule intact; do not activate/replace rule set; only enable after destination and DKIM verification.",
    DependsOn=["AllowSesInvoke","IngestAsyncFailure","WorkerMapping","IngressDlqAlarm","WorkerDlqAlarm","QueueAgeAlarm","IngressDestinationFailureAlarm","IngressDroppedAlarm","SendFailureAlarm","LoopArchiveAlarm","DeliveryBounceAlarm","DeliveryRejectAlarm","DeliveryComplaintAlarm","DeliveryDelayAlarm"])
for resource_id, queue in (("IngressDlqAlarm","IngressFailureQueue"),("WorkerDlqAlarm","WorkerFailureQueue")):
    R[resource_id]=alarm("Failed mail events retained for authorized replay.","AWS/SQS","ApproximateNumberOfMessagesVisible","QueueName",attr(queue,"QueueName"))
R["QueueAgeAlarm"]=alarm("Oldest inbound delivery is delayed >30 minutes.","AWS/SQS","ApproximateAgeOfOldestMessage","QueueName",attr("WorkQueue","QueueName"),1800)
R["IngressDestinationFailureAlarm"]=alarm("Asynchronous failure destination could not retain an ingest event; archive reconciliation required.","AWS/Lambda","DestinationDeliveryFailures","FunctionName",ref("Ingest"),statistic="Sum")
R["IngressDroppedAlarm"]=alarm("Asynchronous event dropped; inspect ingest DLQ and reconcile archive.","AWS/Lambda","AsyncEventsDropped","FunctionName",ref("Ingest"),statistic="Sum")
for logical, pattern, name in (("SendFailure","forward_failed","ForwardFailure"),("LoopArchive","loop_archived","LoopArchived")):
    R[logical+"Metric"]=resource("AWS::Logs::MetricFilter",{"LogGroupName":ref("WorkerLogs"),"FilterPattern":'\"'+pattern+'\"',
        "MetricTransformations":[{"MetricNamespace":"CommonWealth/MailForwarding","MetricName":sub("${AWS::StackName}-"+name),"MetricValue":"1"}]},
        "Counts worker operational errors without inbound message contents.","No PII in logs.")
    R[logical+"Alarm"]=resource("AWS::CloudWatch::Alarm",{"AlarmDescription":"Forwarding failure or possible loop; original archive retained.",
        "Namespace":"CommonWealth/MailForwarding","MetricName":sub("${AWS::StackName}-"+name),"Threshold":1,"ComparisonOperator":"GreaterThanOrEqualToThreshold",
        "EvaluationPeriods":1,"Period":300,"Statistic":"Sum","TreatMissingData":"notBreaching",
        "AlarmActions":iff("HasAlarmTopic",[ref("AlarmTopicArn")],ref("AWS::NoValue"))},
        "Surface failure/loop states for inspection.","Authorized operational alerting required.",DependsOn=[logical+"Metric"])
for subtype in ("Bounce","Reject","Complaint","DeliveryDelay"):
    name="Delivery"+subtype.replace("Delivery","")+"Alarm"
    R[name]=alarm("SES could not complete delivery or recipient complained; original archive retained.","AWS/SES",subtype,"ForwardingRule","cw-org",statistic="Sum")
for output, value in {"ReceiptRule":ref("RuleName"),"ArchivePrefix":"org-mail/","WorkerQueueURL":ref("WorkQueue"),"IngressFailureQueueURL":ref("IngressFailureQueue"),
                       "WorkerFailureQueueURL":ref("WorkerFailureQueue"),"DedupeTableName":ref("DedupeTable"),"ConfigurationSet":ref("ForwardConfiguration")}.items():
    template["Outputs"][output]={"Value":value}

Path("template.json").write_text(json.dumps(template,separators=(",",":"))+"\n")
