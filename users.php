<?php

session_start();

if (!isset($_SESSION["user_id"])) {
    header("Location: index.php");
    exit();
}

require_once __DIR__ . "/db_connect.php";

// ==========================================
// 1. VERIFY CURRENT ADMINISTRATOR
// ==========================================

$current_user_id = (int)$_SESSION["user_id"];

$auth_stmt = $conn->prepare(
    "SELECT role, account_status
     FROM users
     WHERE user_id = ?
     LIMIT 1"
);

if (!$auth_stmt) {
    error_log("User management authorization failed.");
    http_response_code(500);
    exit("Unable to verify account permissions.");
}

$auth_stmt->bind_param("i", $current_user_id);
$auth_stmt->execute();

$auth_result = $auth_stmt->get_result();
$current_user = $auth_result->fetch_assoc();

$auth_stmt->close();

if (
    !$current_user ||
    $current_user["account_status"] !== "active"
) {
    session_unset();
    session_destroy();

    header("Location: index.php");
    exit();
}

if ($current_user["role"] !== "admin") {
    http_response_code(403);
    exit("Access denied. Administrators only.");
}


// ==========================================
// 2. INITIAL SETTINGS
// ==========================================

$message = "";
$message_type = "success";

// Generate CSRF token.
if (
    empty($_SESSION["csrf_token"]) ||
    !is_string($_SESSION["csrf_token"])
) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

$csrf_token = $_SESSION["csrf_token"];


// ==========================================
// 3. GET ACTIVE BRANCHES
// ==========================================

$branches = [];

$branch_result = $conn->query(
    "SELECT branch_id, branch_name
     FROM branches
     WHERE status = 'active'
     ORDER BY branch_name ASC"
);

if (!$branch_result) {
    error_log("Could not retrieve active branches.");
    http_response_code(500);
    exit("Unable to load branch information.");
}

while ($branch = $branch_result->fetch_assoc()) {

    $branches[(int)$branch["branch_id"]] =
        $branch["branch_name"];

}


// ==========================================
// 4. PROCESS POST REQUESTS
// ==========================================

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $submitted_token = $_POST["csrf_token"] ?? "";

    if (
        !is_string($submitted_token) ||
        !hash_equals($csrf_token, $submitted_token)
    ) {

        http_response_code(403);

        $message = "Security verification failed. Reload the page.";

        $message_type = "error";

    }

    // ======================================
    // 5. CREATE EMPLOYEE ACCOUNT
    // ======================================

    elseif (isset($_POST["create_user"])) {

        $full_name = trim($_POST["full_name"] ?? "");

        $username = trim($_POST["username"] ?? "");

        $password = $_POST["password"] ?? "";

        $role = $_POST["role"] ?? "";

        $branch_id = filter_var(
            $_POST["branch_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        if (!is_string($password)) {
            $password = "";
        }

        $password_length = function_exists("mb_strlen")
            ? mb_strlen($password, "UTF-8")
            : strlen($password);

        if (
            $full_name === "" ||
            $username === "" ||
            $password === "" ||
            $branch_id === false ||
            $branch_id <= 0
        ) {

            $message = "Please fill in all required fields.";

            $message_type = "error";

        }

        elseif (
            strlen($full_name) > 100 ||
            strlen($username) > 50 ||
            preg_match('/[\x00-\x1F\x7F]/', $username)
        ) {

            $message = "Please enter valid name and username details.";

            $message_type = "error";

        }

        elseif (
            $password_length < 12 ||
            strlen($password) > 72
        ) {

            $message =
                "Password must contain at least 12 characters " .
                "and must not exceed 72 bytes.";

            $message_type = "error";

        }

        elseif (
            !in_array(
                $role,
                ["branch_manager", "cashier"],
                true
            )
        ) {

            $message = "Please select a valid employee role.";

            $message_type = "error";

        }

        elseif (!isset($branches[$branch_id])) {

            $message = "The selected branch is not active.";

            $message_type = "error";

        }

        else {

            $transaction_started = false;

            try {

                $conn->begin_transaction();

                $transaction_started = true;

                // Hash employee password.
                $hashed_password = password_hash(
                    $password,
                    PASSWORD_DEFAULT
                );

                if ($hashed_password === false) {
                    throw new RuntimeException(
                        "Password hashing failed."
                    );
                }

                // Create account as active.
                $stmt = $conn->prepare(
                    "INSERT INTO users
                    (
                        full_name,
                        username,
                        password,
                        role,
                        branch_id,
                        account_status
                    )
                    VALUES (?, ?, ?, ?, ?, 'active')"
                );

                if (!$stmt) {
                    throw new RuntimeException(
                        "Could not prepare user creation."
                    );
                }

                $stmt->bind_param(
                    "ssssi",
                    $full_name,
                    $username,
                    $hashed_password,
                    $role,
                    $branch_id
                );

                $stmt->execute();

                $stmt->close();

                $conn->commit();

                $transaction_started = false;

                // Record account creation.
                require_once __DIR__ . "/activity_log.php";

                logActivity(
                    $conn,
                    "User Created",
                    "Created " .
                    $role .
                    " account: " .
                    $username
                );

                $message =
                    "Employee account created successfully!";

                $message_type = "success";

                $_SESSION["csrf_token"] =
                    bin2hex(random_bytes(32));

                $csrf_token = $_SESSION["csrf_token"];

            }

            catch (Throwable $e) {

                if ($transaction_started) {
                    $conn->rollback();
                }

                error_log(
                    "User creation error: " . $e->getMessage()
                );

                if ((int)$e->getCode() === 1062) {

                    $message = "This username already exists.";

                } else {

                    $message =
                        "Unable to create the employee account. Please try again.";

                }

                $message_type = "error";

            }

        }

    }


    // ======================================
    // 6. ACTIVATE OR DEACTIVATE ACCOUNT
    // ======================================

    elseif (isset($_POST["change_status"])) {

        $target_user_id = filter_var(
            $_POST["user_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        $new_status = $_POST["new_status"] ?? "";

        if (
            $target_user_id === false ||
            $target_user_id <= 0 ||
            !in_array(
                $new_status,
                ["active", "inactive"],
                true
            )
        ) {

            $message = "Invalid account status request.";

            $message_type = "error";

        } else {

            $transaction_started = false;

            try {

                $conn->begin_transaction();

                $transaction_started = true;

                // Lock the selected employee account.
                $stmt = $conn->prepare(
                    "SELECT
                        user_id,
                        username,
                        role,
                        account_status

                     FROM users

                     WHERE user_id = ?

                     FOR UPDATE"
                );

                $stmt->bind_param(
                    "i",
                    $target_user_id
                );

                $stmt->execute();

                $target_result = $stmt->get_result();

                $target_user = $target_result->fetch_assoc();

                $stmt->close();

                if (!$target_user) {

                    throw new DomainException(
                        "Employee account not found."
                    );

                }

                // Prevent an administrator from
                // deactivating their own account.
                if (
                    $target_user_id === $current_user_id &&
                    $new_status === "inactive"
                ) {

                    throw new DomainException(
                        "You cannot deactivate your own administrator account."
                    );

                }

                // Check whether the requested status
                // is already assigned.
                if (
                    $target_user["account_status"] === $new_status
                ) {

                    $conn->commit();

                    $transaction_started = false;

                    $message =
                        "This employee account is already " .
                        $new_status . ".";

                    $message_type = "error";

                } else {

                    // Prevent deactivation of the last
                    // active administrator.
                    if (
                        $target_user["role"] === "admin" &&
                        $new_status === "inactive"
                    ) {

                        $admin_result = $conn->query(
                            "SELECT user_id
                             FROM users
                             WHERE role = 'admin'
                             AND account_status = 'active'
                             FOR UPDATE"
                        );

                        if ($admin_result->num_rows <= 1) {

                            throw new DomainException(
                                "You cannot deactivate the last active administrator."
                            );

                        }

                    }

                    // Update employee account status.
                    $stmt = $conn->prepare(
                        "UPDATE users
                         SET account_status = ?
                         WHERE user_id = ?"
                    );

                    $stmt->bind_param(
                        "si",
                        $new_status,
                        $target_user_id
                    );

                    $stmt->execute();

                    $stmt->close();

                    $conn->commit();

                    $transaction_started = false;

                    // Record account status change.
                    require_once __DIR__ . "/activity_log.php";

                    if ($new_status === "inactive") {

                        $action = "User Deactivated";

                    } else {

                        $action = "User Activated";

                    }

                    logActivity(
                        $conn,
                        $action,
                        "Employee account " .
                        $target_user["username"] .
                        " was changed to " .
                        $new_status . "."
                    );

                    $message =
                        "Employee account " .
                        $new_status .
                        " successfully.";

                    $message_type = "success";

                    $_SESSION["csrf_token"] =
                        bin2hex(random_bytes(32));

                    $csrf_token = $_SESSION["csrf_token"];

                }

            }

            catch (DomainException $e) {

                if ($transaction_started) {
                    $conn->rollback();
                }

                $message = $e->getMessage();

                $message_type = "error";

            }

            catch (Throwable $e) {

                if ($transaction_started) {
                    $conn->rollback();
                }

                error_log(
                    "Account status update error: " .
                    $e->getMessage()
                );

                $message =
                    "Unable to change employee account status.";

                $message_type = "error";

            }

        }

    }

}


// ==========================================
// 7. GET REGISTERED EMPLOYEES
// ==========================================

$users_result = $conn->query(
    "SELECT
        u.user_id,
        u.full_name,
        u.username,
        u.role,
        u.branch_id,
        u.account_status,
        u.created_at,
        b.branch_name

     FROM users u

     LEFT JOIN branches b
        ON u.branch_id = b.branch_id

     ORDER BY u.user_id DESC"
);

if (!$users_result) {

    error_log("Could not retrieve employee records.");

    http_response_code(500);

    exit("Unable to retrieve employee records.");

}

$users = [];

while ($user = $users_result->fetch_assoc()) {
    $users[] = $user;
}


// ==========================================
// 8. DISPLAY PAGE
// ==========================================

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>User Management - SmartPOS</title>

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
            margin: 0;
            padding: 20px;
        }

        .container {
            max-width: 1200px;
            margin: 30px auto;
            background: white;
            padding: 25px;
            border-radius: 8px;
        }

        h2, h3 {
            color: #17365d;
        }

        input, select {
            display: block;
            width: 100%;
            padding: 12px;
            margin: 12px 0;
            border: 1px solid #ccc;
            border-radius: 5px;
        }

        button {
            background: #17365d;
            color: white;
            padding: 11px 18px;
            border: none;
            border-radius: 5px;
            cursor: pointer;
        }

        button:hover {
            background: #24558c;
        }

        .deactivate {
            background: #dc3545;
        }

        .deactivate:hover {
            background: #b02a37;
        }

        .activate {
            background: #198754;
        }

        .activate:hover {
            background: #146c43;
        }

        .message {
            padding: 12px;
            margin: 15px 0;
            border-radius: 5px;
        }

        .success {
            background: #e8f5e9;
            color: #1b5e20;
        }

        .error {
            background: #f8d7da;
            color: #842029;
        }

        a {
            color: #17365d;
        }

        .table-container {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
            min-width: 900px;
        }

        th, td {
            padding: 12px;
            border: 1px solid #ddd;
            text-align: left;
        }

        th {
            background: #17365d;
            color: white;
        }

        .active-status {
            color: #198754;
            font-weight: bold;
        }

        .inactive-status {
            color: #dc3545;
            font-weight: bold;
        }

        .note {
            background: #eef3f8;
            padding: 12px;
            border-radius: 5px;
            margin: 15px 0;
        }

        .status-form {
            margin: 0;
        }

        @media(max-width: 600px) {

            .container {
                padding: 15px;
                margin: 10px auto;
            }

        }

    </style>

</head>

<body>

<div class="container">

    <h2>SmartPOS - User Management</h2>

    <p>
        Welcome,
        <?php
        echo htmlspecialchars(
            $_SESSION["username"],
            ENT_QUOTES,
            "UTF-8"
        );
        ?>!
    </p>

    <p>
        <a href="dashboard.php">&larr; Back to Dashboard</a>
    </p>

    <hr>

    <!-- CREATE EMPLOYEE -->

    <h3>Create Employee Account</h3>

    <div class="note">
        New employee accounts are activated automatically.
        Only Branch Managers and Cashiers can be created here.
        Administrator accounts cannot be created from this form.
    </div>

    <?php if ($message !== "") { ?>

        <div class="message <?php echo htmlspecialchars($message_type); ?>">

            <?php
            echo htmlspecialchars(
                $message,
                ENT_QUOTES,
                "UTF-8"
            );
            ?>

        </div>

    <?php } ?>

    <form method="POST">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php
            echo htmlspecialchars(
                $csrf_token,
                ENT_QUOTES,
                "UTF-8"
            );
            ?>"
        >

        <input
            type="text"
            name="full_name"
            placeholder="Full Name"
            maxlength="100"
            required
        >

        <input
            type="text"
            name="username"
            placeholder="Username"
            maxlength="50"
            required
        >

        <input
            type="password"
            name="password"
            placeholder="Password (minimum 12 characters)"
            minlength="12"
            maxlength="72"
            autocomplete="new-password"
            required
        >

        <label>Select Employee Role:</label>

        <select name="role" required>

            <option value="">-- Select Role --</option>

            <option value="branch_manager">
                Branch Manager
            </option>

            <option value="cashier">
                Cashier
            </option>

        </select>

        <label>Assign Branch:</label>

        <select name="branch_id" required>

            <option value="">-- Select Branch --</option>

            <?php foreach ($branches as $id => $name) { ?>

                <option value="<?php echo (int)$id; ?>">

                    <?php
                    echo htmlspecialchars(
                        $name,
                        ENT_QUOTES,
                        "UTF-8"
                    );
                    ?>

                </option>

            <?php } ?>

        </select>

        <button type="submit" name="create_user">
            Create Employee Account
        </button>

    </form>

    <hr>

    <!-- EMPLOYEE LIST -->

    <h3>Employee Accounts</h3>

    <div class="note">
        Deactivating an employee prevents future logins.
        Employee sales and historical records are preserved.
        Accounts can be reactivated when required.
    </div>

    <div class="table-container">

        <table>

            <tr>
                <th>ID</th>
                <th>Full Name</th>
                <th>Username</th>
                <th>Role</th>
                <th>Branch</th>
                <th>Account Status</th>
                <th>Date Created</th>
                <th>Actions</th>
            </tr>

            <?php foreach ($users as $user) { ?>

                <?php

                $is_active = (
                    $user["account_status"] === "active"
                );

                $is_current_user = (
                    (int)$user["user_id"] === $current_user_id
                );

                ?>

                <tr>

                    <td>
                        <?php echo (int)$user["user_id"]; ?>
                    </td>

                    <td>
                        <?php
                        echo htmlspecialchars(
                            $user["full_name"],
                            ENT_QUOTES,
                            "UTF-8"
                        );
                        ?>
                    </td>

                    <td>
                        <?php
                        echo htmlspecialchars(
                            $user["username"],
                            ENT_QUOTES,
                            "UTF-8"
                        );
                        ?>
                    </td>

                    <td>
                        <?php
                        echo htmlspecialchars(
                            ucwords(
                                str_replace(
                                    "_",
                                    " ",
                                    $user["role"]
                                )
                            ),
                            ENT_QUOTES,
                            "UTF-8"
                        );
                        ?>
                    </td>

                    <td>
                        <?php
                        if ($user["role"] === "admin") {

                            echo "All Branches";

                        } else {

                            echo htmlspecialchars(
                                $user["branch_name"] ?? "Not Assigned",
                                ENT_QUOTES,
                                "UTF-8"
                            );

                        }
                        ?>
                    </td>

                    <td>

                        <?php if ($is_active) { ?>

                            <span class="active-status">
                                Active
                            </span>

                        <?php } else { ?>

                            <span class="inactive-status">
                                Inactive
                            </span>

                        <?php } ?>

                    </td>

                    <td>
                        <?php
                        echo htmlspecialchars(
                            $user["created_at"],
                            ENT_QUOTES,
                            "UTF-8"
                        );
                        ?>
                    </td>

                    <td>

                        <?php if ($is_current_user) { ?>

                            <strong>Current Account</strong>

                        <?php } else { ?>

                            <form
                                method="POST"
                                class="status-form"
                                onsubmit="return confirm('Are you sure you want to <?php
                                    echo $is_active ? 'deactivate' : 'activate';
                                ?> this employee account?');"
                            >

                                <input
                                    type="hidden"
                                    name="csrf_token"
                                    value="<?php
                                    echo htmlspecialchars(
                                        $csrf_token,
                                        ENT_QUOTES,
                                        "UTF-8"
                                    );
                                    ?>"
                                >

                                <input
                                    type="hidden"
                                    name="user_id"
                                    value="<?php echo (int)$user["user_id"]; ?>"
                                >

                                <input
                                    type="hidden"
                                    name="new_status"
                                    value="<?php
                                    echo $is_active
                                        ? "inactive"
                                        : "active";
                                    ?>"
                                >

                                <?php if ($is_active) { ?>

                                    <button
                                        type="submit"
                                        name="change_status"
                                        class="deactivate"
                                    >
                                        Deactivate
                                    </button>

                                <?php } else { ?>

                                    <button
                                        type="submit"
                                        name="change_status"
                                        class="activate"
                                    >
                                        Activate
                                    </button>

                                <?php } ?>

                            </form>

                        <?php } ?>

                    </td>

                </tr>

            <?php } ?>

        </table>

    </div>

</div>

</body>
</html>

<?php
$conn->close();
?>