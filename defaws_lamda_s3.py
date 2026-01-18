import json
import boto3
import os
from datetime import datetime

# Initialize AWS clients
s3 = boto3.client('s3')
sns = boto3.client('sns')
guardduty = boto3.client('guardduty')

# SNS Topic ARN (we'll update this after creation)
SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN', '')

def lambda_handler(event, context):
    """
    Automated response to GuardDuty findings
    Conservative mode: Alert + Isolate only
    """
    
    print(f"Received event: {json.dumps(event)}")
    
    try:
        # Parse GuardDuty finding from EventBridge
        detail = event.get('detail', {})
        
        # Extract key information
        finding_id = detail.get('id', 'Unknown')
        severity = detail.get('severity', 0)
        finding_type = detail.get('type', 'Unknown')
        resource = detail.get('resource', {})
        
        # Get resource details
        resource_type = resource.get('resourceType', 'Unknown')
        
        # Severity levels: Low (0-3.9), Medium (4-6.9), High (7-8.9), Critical (9-10)
        severity_label = get_severity_label(severity)
        
        print(f"Finding: {finding_type}, Severity: {severity_label} ({severity})")
        
        # Response logic based on severity
        response_actions = []
        
        if severity >= 4.0:  # Medium or higher
            # Extract S3 bucket if applicable
            if resource_type == 'S3Bucket':
                bucket_name = resource.get('s3BucketDetails', [{}])[0].get('name', '')
                
                if bucket_name:
                    # CONSERVATIVE MODE: Add deny-all bucket policy (isolate)
                    isolation_result = isolate_s3_bucket(bucket_name)
                    response_actions.append(f"Isolated S3 bucket: {bucket_name}")
                    
                    # Log the action
                    print(f"Bucket {bucket_name} has been isolated")
        
        # Always send alert for Medium+ severity
        if severity >= 4.0:
            alert_message = format_alert_message(
                finding_type=finding_type,
                severity=severity_label,
                severity_score=severity,
                resource_type=resource_type,
                actions_taken=response_actions,
                finding_id=finding_id
            )
            
            send_sns_alert(alert_message, severity_label)
        
        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': 'Threat response executed',
                'actions': response_actions,
                'severity': severity_label
            })
        }
        
    except Exception as e:
        print(f"Error processing finding: {str(e)}")
        # Send error alert
        error_message = f"ERROR in Defense System: {str(e)}\n\nEvent: {json.dumps(event)}"
        send_sns_alert(error_message, "ERROR")
        
        return {
            'statusCode': 500,
            'body': json.dumps({'error': str(e)})
        }

def get_severity_label(severity_score):
    """Convert numeric severity to label"""
    if severity_score >= 7.0:
        return "HIGH"
    elif severity_score >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"

def isolate_s3_bucket(bucket_name):
    """
    Apply deny-all bucket policy to isolate the bucket
    Conservative containment - prevents further access
    """
    try:
        # Create a deny-all policy
        deny_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DenyAllAccess",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [
                        f"arn:aws:s3:::{bucket_name}",
                        f"arn:aws:s3:::{bucket_name}/*"
                    ],
                    "Condition": {
                        "StringNotEquals": {
                            "aws:PrincipalArn": "arn:aws:iam::*:role/DefenseSystemLambdaRole"
                        }
                    }
                }
            ]
        }
        
        # Apply the policy
        s3.put_bucket_policy(
            Bucket=bucket_name,
            Policy=json.dumps(deny_policy)
        )
        
        return True
        
    except Exception as e:
        print(f"Error isolating bucket {bucket_name}: {str(e)}")
        return False

def format_alert_message(finding_type, severity, severity_score, resource_type, actions_taken, finding_id):
    """Format a human-readable alert message"""
    
    timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
    
    message = f"""
🚨 SECURITY ALERT - Defense System
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

⚠️  SEVERITY: {severity} ({severity_score}/10)
🔍 THREAT TYPE: {finding_type}
📦 RESOURCE: {resource_type}
🆔 FINDING ID: {finding_id}
⏰ DETECTED: {timestamp}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
AUTOMATED ACTIONS TAKEN:
"""
    
    if actions_taken:
        for action in actions_taken:
            message += f"\n✅ {action}"
    else:
        message += "\n📝 Alert only - no automated containment (Low severity)"
    
    message += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
NEXT STEPS:
1. Review finding in GuardDuty console
2. Investigate affected resources
3. Verify legitimacy of actions
4. Remove isolation policy if false positive

View in Console: https://console.aws.amazon.com/guardduty/
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
    
    return message

def send_sns_alert(message, severity):
    """Send alert via SNS"""
    try:
        if not SNS_TOPIC_ARN:
            print("SNS_TOPIC_ARN not configured - skipping alert")
            return False
        
        subject = f"🚨 Security Alert - {severity} Severity Threat Detected"
        
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],  # SNS subject limit
            Message=message
        )
        
        print(f"Alert sent via SNS: {severity}")
        return True
        
    except Exception as e:
        print(f"Error sending SNS alert: {str(e)}")
        return False