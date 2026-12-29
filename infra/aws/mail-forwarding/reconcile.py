"""Read-only operator reconciliation. Reports aged archived IDs lacking completion marker."""
import argparse
import datetime as dt
import re
ID=re.compile(r"[A-Za-z0-9-]{1,128}\Z")
PREFIX="org-mail/"

def missing(s3, ddb, bucket, table, minutes=30):
    threshold=dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=minutes)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket,Prefix=PREFIX):
        for obj in page.get("Contents",[]):
            key=obj["Key"]
            mid=key[len(PREFIX):]
            # SES setup-test object is not incoming mail.
            if not ID.fullmatch(mid) or mid=="AMAZON-SES-SETUP-NOTIFICATION" or obj["LastModified"]>threshold:
                continue
            result=ddb.get_item(TableName=table,Key={"MessageId":{"S":mid}},ConsistentRead=True)
            if not result.get("Item"):
                yield mid
def main():
    import boto3
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bucket",default="cw-inbound-915361877680-us-west-2")
    parser.add_argument("--table",required=True)
    parser.add_argument("--minutes",type=int,default=30)
    args=parser.parse_args()
    session=boto3.Session(region_name="us-west-2")
    for mid in missing(session.client("s3"),session.client("dynamodb"),args.bucket,args.table,args.minutes):
        print(mid)
if __name__=="__main__":main()
