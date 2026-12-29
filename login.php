<?php

// ==========================================
// 1. SECURE SESSION CONFIGURATION
// ==========================================

$isHttps = (
    !empty($_SERVER["HTTPS"]) &&
    $_SERVER["HTTPS"] !== "off"
);

ini_set("session.use_strict_mode", "1");
ini_set("session.use_only_cookies", "1");
ini_set("session.use_trans_sid", "0");

session_set_cookie_params([
    "lifetime" => 0,
    "path" => "/",
    "secure" => $isHttps,
    "httponly" => true,
    "samesite" => "Lax"
]);

session_start();

require_once __DIR__ . "/db_connect.php";


// ==========================================
// 2. LOGIN SECURITY SETTINGS
// ==========================================

$maxUsernameAttempts = 5;
$maxIpAttempts = 100;

$errorMessage = "Invalid username or password.";
$responseStatus = 200;


// ==========================================
// 3. GENERATE SECURITY KEYS
// ==========================================

function generateLoginAttemptKey($type, $value)
{
    return hash("sha256", $type . "|" . $value);
}


// ==========================================
// 4. CHECK LOGIN LOCKOUT
// ==========================================

function isLoginBlocked($conn, $attemptKey)
{
    $stmt = $conn->prepare(
        "SELECT
            CASE
                WHEN locked_until IS NOT NULL
                AND locked_until > NOW()
                THEN 1
                ELSE 0
            END AS blocked
         FROM login_attempts
         WHERE attempt_key = ?
         LIMIT 1"
    );

    $stmt->bind_param("s", $attemptKey);
    $stmt->execute();

    $result = $stmt->get_result();
    $row = $result->fetch_assoc();

    $stmt->close();

    return $row && (int)$row["blocked"] === 1;
}


// ==========================================
// 5. RECORD FAILED LOGIN ATTEMPTS
// ==========================================

function recordFailedLogin($conn, $attemptKey, $limit)
{
    $stmt = $conn->prepare(
        "INSERT IGNORE INTO login_attempts
        (
            attempt_key,
            attempt_count,
            window_started_at
        )
        VALUES (?, 0, NOW())"
    );

    $stmt->bind_param("s", $attemptKey);
    $stmt->execute();
    $stmt->close();


    $stmt = $conn->prepare(
        "UPDATE login_attempts

         SET

            locked_until = CASE

                WHEN window_started_at <=
                     DATE_SUB(NOW(), INTERVAL 15 MINUTE)

                THEN NULL

                WHEN attempt_count + 1 >= ?

                THEN DATE_ADD(NOW(), INTERVAL 15 MINUTE)

                ELSE locked_until

            END,

            attempt_count = CASE

                WHEN window_started_at <=
                     DATE_SUB(NOW(), INTERVAL 15 MINUTE)

                THEN 1

                ELSE attempt_count + 1

            END,

            window_started_at = CASE

                WHEN window_started_at <=
                     DATE_SUB(NOW(), INTERVAL 15 MINUTE)

                THEN NOW()

                ELSE window_started_at

            END

         WHERE attempt_key = ?"
    );

    $stmt->bind_param("is", $limit, $attemptKey);
    $stmt->execute();
    $stmt->close();
}


// ==========================================
// 6. RESET USERNAME ATTEMPTS AFTER LOGIN
// ==========================================

function resetUsernameAttempts($conn, $usernameKey)
{
    $stmt = $conn->prepare(
        "UPDATE login_attempts

         SET
            attempt_count = 0,
            locked_until = NULL,
            window_started_at = NOW()

         WHERE attempt_key = ?"
    );

    $stmt->bind_param("s", $usernameKey);
    $stmt->execute();
    $stmt->close();
}


// ==========================================
// 7. ACCEPT POST REQUESTS ONLY
// ==========================================

if ($_SERVER["REQUEST_METHOD"] !== "POST") {

    header("Location: index.php");
    exit();

}


// ==========================================
// 8. GET LOGIN INFORMATION
// ==========================================

$rawUsername = $_POST["username"] ?? "";
$rawPassword = $_POST["password"] ?? "";

$username = is_string($rawUsername)
    ? trim($rawUsername)
    : "";

$password = is_string($rawPassword)
    ? $rawPassword
    : "";


// Get connecting IP address.

$ipAddress = $_SERVER["REMOTE_ADDR"] ?? "unknown";

if (!filter_var($ipAddress, FILTER_VALIDATE_IP)) {
    $ipAddress = "unknown";
}


// ==========================================
// 9. GENERATE LOGIN ATTEMPT KEYS
// ==========================================

// Username limit applies across different IP addresses.

$usernameKey = generateLoginAttemptKey(
    "username",
    strtolower($username)
);


// IP limit applies across different usernames.

$ipKey = generateLoginAttemptKey(
    "ip_address",
    $ipAddress
);


// ==========================================
// 10. PROCESS LOGIN
// ==========================================

if (
    $username !== "" &&
    $password !== "" &&
    strlen($username) <= 100 &&
    strlen($password) <= 4096
) {

    try {

        // Check username lockout.

        $usernameBlocked = isLoginBlocked(
            $conn,
            $usernameKey
        );


        // Check IP lockout.

        $ipBlocked = isLoginBlocked(
            $conn,
            $ipKey
        );


        if ($usernameBlocked || $ipBlocked) {

            $responseStatus = 429;

            $errorMessage =
                "Too many unsuccessful login attempts. " .
                "Please try again in 15 minutes.";

        } else {

            // ==================================
            // 11. FIND USER ACCOUNT
            // ==================================

            $stmt = $conn->prepare(
                "SELECT
                    u.user_id,
                    u.username,
                    u.password,
                    u.role,
                    u.account_status,
                    u.branch_id,
                    b.branch_name,
                    b.status AS branch_status

                 FROM users u

                 LEFT JOIN branches b
                    ON u.branch_id = b.branch_id

                 WHERE u.username = ?

                 LIMIT 1"
            );

            $stmt->bind_param("s", $username);
            $stmt->execute();

            $result = $stmt->get_result();

            $user = $result->fetch_assoc();

            $stmt->close();


            // ==================================
            // 12. VERIFY PASSWORD
            // ==================================

            $validPassword = (
                $user &&
                password_verify(
                    $password,
                    $user["password"]
                )
            );


            // ==================================
            // 13. CHECK ACCOUNT STATUS
            // ==================================

            $accountIsActive = (
                $user &&
                $user["account_status"] === "active"
            );


            // ==================================
            // 14. VERIFY BRANCH ASSIGNMENT
            // ==================================

            $isOwner = (
                $user &&
                $user["role"] === "admin"
            );

            $hasValidBranch = (
                $user &&
                $user["branch_id"] !== null &&
                $user["branch_status"] === "active"
            );


            // ==================================
            // 15. COMPLETE LOGIN
            // ==================================

            if (
                $validPassword &&
                $accountIsActive &&
                ($isOwner || $hasValidBranch)
            ) {

                // Reset failed attempts for this username.

                resetUsernameAttempts(
                    $conn,
                    $usernameKey
                );


                // Regenerate session ID.

                session_regenerate_id(true);


                // Store authenticated user information.

                $_SESSION["user_id"] = (int)$user["user_id"];

                $_SESSION["username"] = $user["username"];

                $_SESSION["role"] = $user["role"];

                $_SESSION["branch_id"] = $user["branch_id"];

                $_SESSION["branch_name"] = $user["branch_name"];


                // Record successful login.

                require_once __DIR__ . "/activity_log.php";

                logActivity(
                    $conn,
                    "Login",
                    "User successfully logged into SmartPOS."
                );


                $conn->close();

                header("Location: dashboard.php");
                exit();

            } else {

                // ==================================
                // 16. RECORD FAILED LOGIN
                // ==================================

                recordFailedLogin(
                    $conn,
                    $usernameKey,
                    $maxUsernameAttempts
                );

                recordFailedLogin(
                    $conn,
                    $ipKey,
                    $maxIpAttempts
                );


                // Check whether lockout was triggered.

                if (
                    isLoginBlocked($conn, $usernameKey) ||
                    isLoginBlocked($conn, $ipKey)
                ) {

                    $responseStatus = 429;

                    $errorMessage =
                        "Too many unsuccessful login attempts. " .
                        "Please try again in 15 minutes.";

                }

            }

        }

    } catch (Throwable $e) {

        error_log(
            "SmartPOS login security error: " . $e->getMessage()
        );

        $responseStatus = 500;

        $errorMessage =
            "Login is temporarily unavailable. Please try again later.";

    }

}


$conn->close();

http_response_code($responseStatus);

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>SmartPOS Login</title>

</head>

<body style="font-family: Arial; text-align: center; padding: 50px;">

    <h2>Login Failed</h2>

    <p style="color: red;">

        <?php
        echo htmlspecialchars(
            $errorMessage,
            ENT_QUOTES,
            "UTF-8"
        );
        ?>

    </p>

    <a href="index.php">Return to Login</a>

</body>
</html>