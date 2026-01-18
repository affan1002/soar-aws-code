
---

## **Scaling Strategy: From Single to Multi-Service**

---

### **Step 1: Understand the Pattern**

**Current Architecture (S3 Only):**
```
GuardDuty → EventBridge → Lambda → S3 Response
```

**Scaled Architecture (All Services):**
```
GuardDuty → EventBridge → Lambda → Response Router
                                         |
                    ┌────────────────────┼─────────────────┐
                    ↓                    ↓                 ↓
                S3 Handler          EC2 Handler       IAM Handler
                    ↓                    ↓                 ↓
              Isolate Bucket      Quarantine VM      Disable Keys
```

**Same pipeline, different handlers!**

---

## **Step 2: Modify Lambda Function Structure**

### **Current Code Structure (Single Service):**
```python
def lambda_handler(event, context):
    # Parse event
    # Check severity
    # Handle S3 only
    # Send alert
```

### **New Code Structure (Multi-Service):**
```python
def lambda_handler(event, context):
    """Main router - delegates to resource handlers"""
    finding = parse_finding(event)
    
    # Route to appropriate handler
    handler = get_resource_handler(finding['resource_type'])
    result = handler.respond(finding)
    
    # Send alert
    send_alert(finding, result)
```

---

## **Step 3: Implementation - Handler Classes**

Here's how to structure your code for scalability:

### **Base Handler (Template for All Services):**
```python
class ResourceHandler:
    """Base class for all resource handlers"""
    
    def __init__(self):
        self.actions_taken = []
    
    def should_respond(self, severity):
        """Common logic - only act on Medium+"""
        return severity >= 4.0
    
    def respond(self, finding):
        """Override this in each handler"""
        raise NotImplementedError
    
    def log_action(self, action):
        """Track what we did"""
        self.actions_taken.append(action)
        print(f"Action: {action}")
```

---

### **S3 Handler (What You Have Now):**
```python
class S3Handler(ResourceHandler):
    def __init__(self):
        super().__init__()
        self.s3 = boto3.client('s3')
    
    def respond(self, finding):
        severity = finding['severity']
        bucket_name = finding['resource']['s3_bucket_name']
        
        if not self.should_respond(severity):
            return {'action': 'alert_only'}
        
        # Isolate bucket
        self.isolate_bucket(bucket_name)
        self.log_action(f"Isolated S3 bucket: {bucket_name}")
        
        # Enable MFA delete for critical threats
        if severity >= 7.0:
            self.enable_mfa_delete(bucket_name)
            self.log_action(f"Enabled MFA delete on: {bucket_name}")
        
        return {
            'action': 'contained',
            'actions_taken': self.actions_taken
        }
    
    def isolate_bucket(self, bucket_name):
        """Apply deny-all policy"""
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "DenyAllAccess",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}/*"
                ]
            }]
        }
        self.s3.put_bucket_policy(
            Bucket=bucket_name,
            Policy=json.dumps(policy)
        )
```

---

### **EC2 Handler (New Service):**
```python
class EC2Handler(ResourceHandler):
    def __init__(self):
        super().__init__()
        self.ec2 = boto3.client('ec2')
    
    def respond(self, finding):
        severity = finding['severity']
        instance_id = finding['resource']['instance_id']
        
        if not self.should_respond(severity):
            return {'action': 'alert_only'}
        
        # Create snapshot (backup/forensics)
        snapshot_id = self.create_snapshot(instance_id)
        self.log_action(f"Created snapshot: {snapshot_id}")
        
        # Isolate network
        self.quarantine_instance(instance_id)
        self.log_action(f"Quarantined instance: {instance_id}")
        
        # Tag for investigation
        self.tag_instance(instance_id, 'ThreatDetected', finding['type'])
        self.log_action(f"Tagged instance: {instance_id}")
        
        # Stop instance only for CRITICAL threats
        if severity >= 9.0:
            self.stop_instance(instance_id)
            self.log_action(f"Stopped instance: {instance_id}")
        
        return {
            'action': 'contained',
            'actions_taken': self.actions_taken
        }
    
    def create_snapshot(self, instance_id):
        """Backup before containment"""
        # Get volumes attached to instance
        response = self.ec2.describe_instances(InstanceIds=[instance_id])
        volumes = response['Reservations'][0]['Instances'][0]['BlockDeviceMappings']
        
        snapshot_ids = []
        for volume in volumes:
            volume_id = volume['Ebs']['VolumeId']
            snapshot = self.ec2.create_snapshot(
                VolumeId=volume_id,
                Description=f"Threat containment snapshot for {instance_id}"
            )
            snapshot_ids.append(snapshot['SnapshotId'])
        
        return snapshot_ids[0] if snapshot_ids else None
    
    def quarantine_instance(self, instance_id):
        """Isolate network by changing security group"""
        # Create or get quarantine security group
        sg_id = self.get_or_create_quarantine_sg()
        
        # Apply quarantine security group (blocks all traffic)
        self.ec2.modify_instance_attribute(
            InstanceId=instance_id,
            Groups=[sg_id]
        )
    
    def get_or_create_quarantine_sg(self):
        """Create isolated security group with no rules"""
        try:
            response = self.ec2.describe_security_groups(
                Filters=[{'Name': 'group-name', 'Values': ['quarantine-sg']}]
            )
            if response['SecurityGroups']:
                return response['SecurityGroups'][0]['GroupId']
        except:
            pass
        
        # Create new quarantine SG
        response = self.ec2.create_security_group(
            GroupName='quarantine-sg',
            Description='Quarantine security group - blocks all traffic'
        )
        sg_id = response['GroupId']
        
        # Remove all outbound rules (default allows all)
        self.ec2.revoke_security_group_egress(
            GroupId=sg_id,
            IpPermissions=[{
                'IpProtocol': '-1',
                'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
            }]
        )
        
        return sg_id
    
    def tag_instance(self, instance_id, key, value):
        """Tag for investigation"""
        self.ec2.create_tags(
            Resources=[instance_id],
            Tags=[
                {'Key': key, 'Value': value},
                {'Key': 'QuarantineDate', 'Value': datetime.utcnow().isoformat()}
            ]
        )
    
    def stop_instance(self, instance_id):
        """Stop the instance (aggressive response)"""
        self.ec2.stop_instances(InstanceIds=[instance_id])
```

---

### **IAM Handler (New Service):**
```python
class IAMHandler(ResourceHandler):
    def __init__(self):
        super().__init__()
        self.iam = boto3.client('iam')
        self.sts = boto3.client('sts')
    
    def respond(self, finding):
        severity = finding['severity']
        access_key_id = finding['resource']['access_key_id']
        username = finding['resource']['username']
        
        if not self.should_respond(severity):
            return {'action': 'alert_only'}
        
        # Disable compromised access key
        self.disable_access_key(username, access_key_id)
        self.log_action(f"Disabled access key: {access_key_id}")
        
        # Attach deny-all policy (immediately revoke permissions)
        self.attach_deny_policy(username)
        self.log_action(f"Revoked permissions for user: {username}")
        
        # For critical threats, delete access keys
        if severity >= 8.0:
            self.delete_access_keys(username)
            self.log_action(f"Deleted all access keys for: {username}")
        
        return {
            'action': 'contained',
            'actions_taken': self.actions_taken
        }
    
    def disable_access_key(self, username, access_key_id):
        """Immediately disable the compromised key"""
        self.iam.update_access_key(
            UserName=username,
            AccessKeyId=access_key_id,
            Status='Inactive'
        )
    
    def attach_deny_policy(self, username):
        """Attach explicit deny policy"""
        policy_name = 'ThreatResponseDenyAll'
        policy_document = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*"
            }]
        }
        
        try:
            self.iam.put_user_policy(
                UserName=username,
                PolicyName=policy_name,
                PolicyDocument=json.dumps(policy_document)
            )
        except Exception as e:
            print(f"Error attaching deny policy: {e}")
    
    def delete_access_keys(self, username):
        """Delete all access keys (aggressive)"""
        response = self.iam.list_access_keys(UserName=username)
        for key in response['AccessKeyMetadata']:
            self.iam.delete_access_key(
                UserName=username,
                AccessKeyId=key['AccessKeyId']
            )
```

---

### **RDS Handler (New Service):**
```python
class RDSHandler(ResourceHandler):
    def __init__(self):
        super().__init__()
        self.rds = boto3.client('rds')
    
    def respond(self, finding):
        severity = finding['severity']
        db_instance_id = finding['resource']['db_instance_id']
        
        if not self.should_respond(severity):
            return {'action': 'alert_only'}
        
        # Create snapshot (backup)
        snapshot_id = self.create_snapshot(db_instance_id)
        self.log_action(f"Created RDS snapshot: {snapshot_id}")
        
        # Isolate network
        self.isolate_database(db_instance_id)
        self.log_action(f"Isolated database: {db_instance_id}")
        
        # Rotate master password for critical threats
        if severity >= 8.0:
            self.rotate_master_password(db_instance_id)
            self.log_action(f"Rotated master password: {db_instance_id}")
        
        return {
            'action': 'contained',
            'actions_taken': self.actions_taken
        }
    
    def create_snapshot(self, db_instance_id):
        """Backup database"""
        snapshot_id = f"{db_instance_id}-threat-{int(time.time())}"
        response = self.rds.create_db_snapshot(
            DBSnapshotIdentifier=snapshot_id,
            DBInstanceIdentifier=db_instance_id
        )
        return response['DBSnapshot']['DBSnapshotIdentifier']
    
    def isolate_database(self, db_instance_id):
        """Change security group to block access"""
        # Get quarantine security group
        sg_id = self.get_or_create_quarantine_sg()
        
        # Modify DB instance
        self.rds.modify_db_instance(
            DBInstanceIdentifier=db_instance_id,
            VpcSecurityGroupIds=[sg_id],
            ApplyImmediately=True
        )
```

---

## **Step 4: Handler Registry & Router**

### **Handler Registry:**
```python
# Map resource types to handlers
HANDLER_REGISTRY = {
    'S3Bucket': S3Handler,
    'Instance': EC2Handler,
    'AccessKey': IAMHandler,
    'DBInstance': RDSHandler,
    # Add more as needed
}

def get_resource_handler(resource_type):
    """Get appropriate handler for resource type"""
    handler_class = HANDLER_REGISTRY.get(resource_type)
    
    if handler_class:
        return handler_class()
    else:
        return DefaultHandler()  # Alert only

class DefaultHandler(ResourceHandler):
    """Fallback for unknown resource types"""
    def respond(self, finding):
        return {
            'action': 'alert_only',
            'reason': f"No handler for resource type: {finding['resource_type']}"
        }
```

---

## **Step 5: Main Lambda Handler (Updated)**

### **Complete Multi-Service Lambda:**
```python
import json
import boto3
import os
from datetime import datetime

# Initialize SNS
sns = boto3.client('sns')
SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN', '')

def lambda_handler(event, context):
    """
    Multi-service autonomous defense system
    Routes findings to appropriate resource handlers
    """
    
    print(f"Received event: {json.dumps(event)}")
    
    try:
        # Parse GuardDuty finding
        finding = parse_finding(event)
        
        # Get appropriate handler
        handler = get_resource_handler(finding['resource_type'])
        
        # Execute response
        result = handler.respond(finding)
        
        # Send alert
        send_alert(finding, result)
        
        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': 'Threat response executed',
                'resource_type': finding['resource_type'],
                'result': result
            })
        }
        
    except Exception as e:
        print(f"Error: {str(e)}")
        send_error_alert(str(e), event)
        return {
            'statusCode': 500,
            'body': json.dumps({'error': str(e)})
        }

def parse_finding(event):
    """Extract key information from GuardDuty finding"""
    detail = event.get('detail', {})
    resource = detail.get('resource', {})
    
    # Determine resource type
    resource_type = resource.get('resourceType', 'Unknown')
    
    # Extract resource-specific details
    resource_details = {}
    if resource_type == 'S3Bucket':
        resource_details = {
            's3_bucket_name': resource.get('s3BucketDetails', [{}])[0].get('name', '')
        }
    elif resource_type == 'Instance':
        resource_details = {
            'instance_id': resource.get('instanceDetails', {}).get('instanceId', '')
        }
    elif resource_type == 'AccessKey':
        resource_details = {
            'access_key_id': resource.get('accessKeyDetails', {}).get('accessKeyId', ''),
            'username': resource.get('accessKeyDetails', {}).get('userName', '')
        }
    elif resource_type == 'DBInstance':
        resource_details = {
            'db_instance_id': resource.get('rdsDbInstanceDetails', {}).get('dbInstanceIdentifier', '')
        }
    
    return {
        'id': detail.get('id', 'Unknown'),
        'type': detail.get('type', 'Unknown'),
        'severity': detail.get('severity', 0),
        'resource_type': resource_type,
        'resource': resource_details,
        'region': detail.get('region', ''),
        'account_id': detail.get('accountId', ''),
        'timestamp': detail.get('updatedAt', '')
    }

def send_alert(finding, result):
    """Send SNS alert with results"""
    severity_label = get_severity_label(finding['severity'])
    
    message = f"""
🚨 SECURITY ALERT - Multi-Service Defense System
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

⚠️  SEVERITY: {severity_label} ({finding['severity']}/10)
🔍 THREAT TYPE: {finding['type']}
📦 RESOURCE TYPE: {finding['resource_type']}
🆔 RESOURCE: {json.dumps(finding['resource'], indent=2)}
🆔 FINDING ID: {finding['id']}
⏰ DETECTED: {finding['timestamp']}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
AUTOMATED RESPONSE:
Action: {result.get('action', 'unknown')}

Actions Taken:
"""
    
    for action in result.get('actions_taken', []):
        message += f"✅ {action}\n"
    
    message += """
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
NEXT STEPS:
1. Review finding in GuardDuty console
2. Investigate affected resources
3. Verify legitimacy of containment
4. Restore access if false positive

View in Console: https://console.aws.amazon.com/guardduty/
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
    
    if SNS_TOPIC_ARN:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"🚨 {severity_label} Alert - {finding['resource_type']} Threat",
            Message=message
        )

def get_severity_label(severity_score):
    if severity_score >= 7.0:
        return "HIGH"
    elif severity_score >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"

# Include all handler classes here...
# (S3Handler, EC2Handler, IAMHandler, RDSHandler, etc.)
```

---

## **Step 6: Update IAM Permissions**

Your Lambda needs permissions for all services:

### **Updated IAM Policy:**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:PutBucketPolicy",
        "s3:PutBucketVersioning",
        "s3:PutBucketPublicAccessBlock"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "ec2:CreateSnapshot",
        "ec2:StopInstances",
        "ec2:ModifyInstanceAttribute",
        "ec2:CreateSecurityGroup",
        "ec2:DescribeSecurityGroups",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:CreateTags"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "iam:UpdateAccessKey",
        "iam:PutUserPolicy",
        "iam:ListAccessKeys",
        "iam:DeleteAccessKey"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "rds:CreateDBSnapshot",
        "rds:ModifyDBInstance",
        "rds:DescribeDBInstances"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "sns:Publish",
        "guardduty:GetFindings",
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ],
      "Resource": "*"
    }
  ]
}
```

---


### **Option C: Separate Lambda Functions**
```
GuardDuty → EventBridge → Multiple Rules
                              |
              ┌───────────────┼──────────────┐
              ↓               ↓              ↓
         S3 Lambda      EC2 Lambda     IAM Lambda
```
**Pros:** Isolated, easier to debug
**Cons:** More complex EventBridge rules

---


### **To Scale to Multi-Service:**

**1. Code Changes:**
- Add handler classes for each resource type
- Update main lambda_handler to route
- Update IAM permissions

**2. Testing:**
- Generate sample findings for each service
- Verify each handler works correctly
- Test in non-production first

**3. Monitoring:**
- Watch Lambda execution logs
- Track false positives by service
- Tune severity thresholds per service

**4. Documentation:**
- Document response actions per service
- Create runbooks for manual intervention
- Train team on system behavior

---

