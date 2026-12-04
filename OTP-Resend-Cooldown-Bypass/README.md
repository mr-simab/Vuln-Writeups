# OTP Resend Cooldown Bypass: When a Frontend Timer Is Not a Security Control

> **Key finding:** During an assessment, the password-recovery interface displayed a resend countdown, yet direct requests to the same recovery API returned successful responses. Also **four distinct OTP emails** associated with the repeated requests were captured. This provides evidence of a weakness in enforcing the intended resend cooldown at the backend.

## 1. Vulnerability overview

| Field | Details |
| --- | --- |
| Title | *Missing Server-Side Validation on OTP Resend Cooldown (OTP Flooding Vulnerability)* |
| Assessment topic | OTP resend cooldown / password-recovery request throttling |
| Application | UpToSkills |
| Affected endpoint | `POST https://gateway.uptoskills.com/api/auth/forgot-password` |
| Attack surface | Public *Forgot Password* and *Resend OTP* flow |
| Testing date | **4 July 2026** |
| Tools Used | Burp Suite Community Edition, CURL |

## 2. How the OTP resend flow should work

Password-recovery flows usually issue a short-lived one-time password (OTP) to an address associated with an account. To limit repeated messages, the application can impose a resend cooldown and a broader request budget.

The visual countdown is useful feedback, but it runs in a browser controlled by the user. If the API does not independently enforce the same policy, bypassing the interface may allow more recovery requests than the UI implies.

**The trust boundary is the important part:** The backend must decide whether another OTP is allowed, a disabled button must never be the only gate.

```mermaid
sequenceDiagram
    participant U as User Interface
    participant A as Recovery API
    participant M as Email Service

    U->>A: Request initial OTP
    A->>M: Send OTP email
    M-->>U: OTP email delivered
    A-->>U: Successful response

    Note over U: Resend button disabled
    Note over U: Countdown timer active

    U->>A: Replay OTP request during cooldown
    A-->>U: Successful response observed
    A->>M: Additional OTP generated
    M-->>U: Another OTP email delivered

    Note over A: Server-side cooldown enforcement missing
```

## 3. Testing setup

The assessment used the application’s password-recovery workflow, a registered test email address, Burp Suite, and repeated HTTP requests. 
For safe publication, the original test mailbox, all OTP values, and nonessential local identifiers have been removed from the figures. 

## 4. Reproduction sequence and evidence

### Step 1 - Open the login and password-recovery interface

Navigate to the UpToSkills login page and selected the **Forgot Password** option.

![Original login interface showing the Forgot Password entry point](assets/01-login-and-recovery-entry.png)

*Figure 1 - Login screen with the recovery entry point*

### Step 2 - Submit an account-controlled email address

The recovery form accepted a registered email address and offered a **Send OTP** action.

![Forgot Password form with the Send OTP button](assets/02-password-recovery-form.png)

*Figure 2 - Password-recovery form.*

### Step 3 - Verify the initial OTP email

An email titled **“Your UptoSkills Password Reset OTP”** was received. The email describes the code as valid for **10 minutes**. This establishes an initial functional recovery email path, it does not by itself show the resend bypass. 

![Recovery email showing OTP message](assets/03-otp-email-confirmation.png)

*Figure 3 - Initial recovery OTP delivery.*

### Step 4 - Observe the frontend cooldown

After requesting an OTP, the user interface displayed the resend countdown. **“Resend OTP in 92s.”**

![Frontend shows Resend OTP in 92 seconds](assets/04-frontend-countdown.png)

*Figure 4 - The application tells the user to wait before requesting another OTP.*

### Step 5 - Examine direct API behavior during repeat requests

Use HTTP requests to the recovery endpoint instead of clicking the disabled UI control. The terminal screenshot shows a **four-request test**, with four JSON responses reporting `"success": true` and the generic message that a reset OTP has been sent *if the account exists*.

A representation of the **request structure** in the report is:

```http
POST /api/auth/forgot-password HTTP/2
Host: gateway.uptoskills.com
Content-Type: application/json

{"email":"<TEST_EMAIL>"}
```

The response text:

```json
{
  "success": true,
  "message": "If an account with this email exists, a password reset OTP has been sent."
}
```

![Terminal output shows four successful generic recovery API responses](assets/05-four-backend-success-responses.png)

*Figure 5 - Low-volume direct-request test and four success responses.*

### Step 6 - Correlate with delivered OTP emails

The report includes a screenshot containing **four separate recovery email bodies**, each showing a different OTP value. 

![Four separate password reset emails, with all OTP codes redacted](assets/06-four-distinct-otp-emails.png)

*Figure 6 - Four distinct OTP emails.*

Taken together, the terminal output and the delivered-email screenshot support the central observation: the recovery workflow could generate multiple OTP messages under the tested conditions. This occurred while the browser still showed the cooldown.

## 5. Expected behavior vs. observed behavior

| Security property | Expected | Historical observation |
| --- | --- | --- |
| Frontend cooldown | Prevent another UI submission until the timer expires | **Observed:** the interface displayed `Resend OTP in 92s` |
| Backend cooldown | Reject or defer early resend requests regardless of UI | **Reported weakness:** direct requests were accepted during the timer |
| Repeated API responses | If throttled, return a controlled limit response such as `429` | **Observed:** four generic `success: true` responses |
| OTP delivery | Avoid generating a new OTP for each prohibited resend | **Observed:** four distinct received OTP email bodies |
| Evidence of broad flood/DoS impact | Requires capacity/volume measurements | **Not demonstrated** |

## 6. Security impact

### Demonstrated within the test

- Multiple direct recovery requests returned positive API-level responses.
- Multiple distinct OTP emails were received by the test mailbox.
- The UI exposed a resend cooldown, while the report states the direct API flow did not respect it.

### Potential consequences if abuse controls are insufficient

- **Inbox flooding:** repeated unsolicited recovery messages can disrupt or annoy account owners.
- **Infrastructure overhead:** repeated OTP generation, delivery, and logging can consume email and application resources.
- **Recovery-process interference:** successive codes may create confusion or invalidate previous codes, depending on backend logic.
- **Availability impact:** sustained high-volume misuse might affect recovery service quality.

## 7. Recommended remediation

1. **Enforce cooldowns on the server.** Persist the last eligible recovery-request time per account or normalized recipient and check it before generating another code or sending mail.
2. **Make checks atomic.** Use a transactional write or shared cache operation so concurrent requests cannot slip past the same cooldown.
3. **Apply layered limits.** Combine per-account and per-source limits with sensible overall delivery quotas, avoiding permanent lockout of legitimate users.
4. **Return appropriate feedback.** Once the policy is exceeded, use `429 Too Many Requests` and `Retry-After` where appropriate, while maintaining a response strategy that does not expose whether an address is registered.
5. **Protect OTP lifecycle.** Set an expiration time, control issuance/rotation semantics, and ensure older codes are invalidated according to a documented policy.
6. **Monitor safely.** Alert on abnormal recovery traffic without logging OTP values or other secrets.
7. **Keep the frontend timer as UX.** The countdown should reflect the server’s policy; it should not implement the security policy by itself.

### Verification criteria for remediation

Test the fix in an **staging environment** using an owned mailbox:

| Regression test | Passing result |
| --- | --- |
| First eligible recovery request | Standard generic response and, for a valid test account, one message |
| Repeat request before cooldown expires | No second OTP delivered, limited request handled according to policy |
| Direct HTTP request while UI button is disabled | Exactly the same policy enforcement as the UI path |
| Two requests arriving nearly together | At most the permitted number of sends |
| Request after cooldown | Eligible request succeeds normally |
| Sustained recovery requests within approved test limits | Delivery quota and monitoring behave as configured |

## 8. Lessons from the assessment

The security lesson is not simply that a countdown can be bypassed. It is that **browser interface state is not a security boundary**. A professionally designed recovery flow must retain server-side control over both OTP generation and delivery, even when clients submit requests directly.

## 9. Conclusion

The assessment documents four successful recovery API responses and four distinct OTP emails, while also showing a frontend resend countdown. These observations support the finding that OTP resend controls were not sufficiently enforced at the server boundary under the tested conditions.

---
