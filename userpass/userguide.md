# Get and use a kubeconfig file

The kubeconfig file lets `kubectl` connect to a Kubernetes cluster. The file contains your client certificate and private key.

## Before you start

- Get the HTTPS address of the kubeconfig form from your administrator.
- Make sure that you have your Active Directory (AD) account name and password.
- If the form has an approval token field, get a token from your administrator.
- Make sure that `kubectl` is available on your computer.

## Get the file

1. Open the HTTPS address in your browser.
2. Enter your short AD account name in **Имя в Active Directory**.
3. Enter your AD password in **Пароль**.
4. If the **Одноразовый токен администратора** field is present, enter your approval token.
5. Click **Создать kubeconfig**.
6. In a private directory on your computer, create a file with the name `kubeconfig`.
7. On Linux or macOS, set the file permissions to `0600` from that directory.

   ```sh
   chmod 600 ./kubeconfig
   ```

8. Copy all the text from the kubeconfig output field.
9. Paste the text into the file.
10. Save the file.

New approval codes have the format `XXXX-XXXX-XXXX`. Each X is an uppercase English letter or a digit.

Keep the file private. The private key gives access to the cluster with your Kubernetes permissions.

## Check cluster access

1. Open a terminal in the directory that contains your kubeconfig file.
2. Run this command to check which cluster the file specifies.

   ```sh
   kubectl --kubeconfig=./kubeconfig config view --minify
   ```

3. Run this command to check if you can get pods in the `default` namespace.

   ```sh
   kubectl --kubeconfig=./kubeconfig auth can-i get pods -n default
   ```

The answer `yes` means that Kubernetes permits the specified operation. The answer `no` means that Kubernetes denies that operation.

If your administrator enables group information, the client certificate contains your direct AD groups. Kubernetes can use these groups to give access.

## If you cannot get the file

| Condition | Action |
| --- | --- |
| The form reports an error for the address. | Open the HTTPS address from your administrator. |
| The form rejects your AD sign-in. | Check your AD account name and password. |
| The service reports an AD attempt limit. | Wait until the AD attempt window ends. |
| The token expires or reaches its limit. | Ask your administrator for a new token. |
| The service accepts your sign-in but the kubeconfig output does not appear. | If you used a token, ask your administrator for a new token. |

## AD and token limits

### AD account

The `[ad] max_attempts` setting gives the maximum number of password checks for one AD account in one time window. The default limit is three checks.

The `[ad] attempt_window_seconds` setting gives the length of the window. The default is 900 seconds. The window starts with the first password check. A successful password check resets the counter.

If `[ad] allowed_group_dns` contains group names, your account must be a direct member of at least one group. If the setting is empty or absent, the service skips the group check.

### Approval token

When `[token] enabled` is true, the `[token] max_failed_attempts` setting limits the number of attempts with each valid token. The default limit is three attempts.

The service counts each request that uses a valid token for the specified AD account before it contacts AD. The service marks the token as used after a successful AD sign-in. The default token lifetime is 60 minutes.

An incorrect token code does not change the counter. The AD account limit and the token limit apply independently.

## Administrator instructions

See the [service README](README.md) for installation, configuration, and token management.
