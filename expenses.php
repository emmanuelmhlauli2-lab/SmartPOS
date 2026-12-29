<?php

// ==========================================
// SMARTPOS EXPENSE MANAGEMENT SECURITY
// ==========================================

ini_set("display_errors", "0");
error_reporting(E_ALL);

// Verify login, current role and account status.
require_once __DIR__ . "/auth_check.php";


// ==========================================
// USER PERMISSIONS
// ==========================================

$role = $_SESSION["role"] ?? "";

$is_admin = ($role === "admin");
$is_manager = ($role === "branch_manager");

if (!$is_admin && !$is_manager) {
    http_response_code(403);
    exit("Access denied. Only administrators and branch managers can manage expenses.");
}

$user_id = (int)$_SESSION["user_id"];
$branch_id = (int)($_SESSION["branch_id"] ?? 0);

$message = "";
$message_type = "success";

$currency = "USD";
$edit_expense = null;
$manager_branch = "";


// ==========================================
// VERIFY MANAGER BRANCH
// ==========================================

if ($is_manager) {

    $stmt = $conn->prepare(
        "SELECT branch_name
         FROM branches
         WHERE branch_id = ?
         AND status = 'active'"
    );

    $stmt->bind_param("i", $branch_id);
    $stmt->execute();

    $branch_result = $stmt->get_result();

    if ($branch_result->num_rows !== 1) {

        $stmt->close();

        session_unset();
        session_destroy();

        header("Location: index.php");
        exit();

    }

    $manager_branch = $branch_result->fetch_assoc()["branch_name"];

    $stmt->close();

}


// ==========================================
// GET ACTIVE BRANCHES
// ==========================================

$active_branches = [];

$branch_result = $conn->query(
    "SELECT branch_id, branch_name
     FROM branches
     WHERE status = 'active'
     ORDER BY branch_name"
);

if ($branch_result) {

    while ($branch = $branch_result->fetch_assoc()) {

        $active_branches[(int)$branch["branch_id"]] =
            $branch["branch_name"];

    }

}


// ==========================================
// CSRF PROTECTION
// ==========================================

if (
    empty($_SESSION["csrf_token"]) ||
    !is_string($_SESSION["csrf_token"])
) {

    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

}


// ==========================================
// GET BUSINESS CURRENCY
// ==========================================

$settings_result = $conn->query(
    "SELECT currency
     FROM business_settings
     LIMIT 1"
);

if ($settings_result && $settings_result->num_rows > 0) {

    $currency = $settings_result->fetch_assoc()["currency"];

}


// ==========================================
// ACTIVITY LOGGING HELPER
// ==========================================

function recordExpenseActivity(
    $conn,
    $action,
    $description,
    $is_admin,
    $branch_id
) {

    require_once __DIR__ . "/activity_log.php";

    // Administrators may specify the affected branch.
    // Managers automatically use their assigned branch.

    $affected_branch = $is_admin
        ? $branch_id
        : null;

    $success = logActivity(
        $conn,
        $action,
        $description,
        $affected_branch
    );

    if (!$success) {

        throw new RuntimeException(
            "Could not record expense activity."
        );

    }

}


// ==========================================
// PROCESS POST REQUESTS
// ==========================================

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $submitted_token = $_POST["csrf_token"] ?? "";

    if (
        !is_string($submitted_token) ||
        !hash_equals($_SESSION["csrf_token"], $submitted_token)
    ) {

        http_response_code(403);

        exit("Security verification failed. Please reload the page.");

    }


    // ======================================
    // DELETE EXPENSE
    // ======================================

    if (isset($_POST["delete_expense"])) {

        $expense_id = filter_var(
            $_POST["expense_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        if ($expense_id === false || $expense_id <= 0) {

            $message = "Invalid expense selected.";
            $message_type = "error";

        } else {

            $transaction_started = false;

            try {

                $conn->begin_transaction();

                $transaction_started = true;


                // Retrieve and lock expense record.
                if ($is_admin) {

                    $stmt = $conn->prepare(
                        "SELECT *
                         FROM expenses
                         WHERE expense_id = ?
                         FOR UPDATE"
                    );

                    $stmt->bind_param("i", $expense_id);

                } else {

                    $stmt = $conn->prepare(
                        "SELECT *
                         FROM expenses
                         WHERE expense_id = ?
                         AND branch_id = ?
                         FOR UPDATE"
                    );

                    $stmt->bind_param(
                        "ii",
                        $expense_id,
                        $branch_id
                    );

                }

                $stmt->execute();

                $expense_result = $stmt->get_result();

                $expense = $expense_result->fetch_assoc();

                $stmt->close();


                if (!$expense) {

                    throw new DomainException(
                        "Expense does not exist or does not belong to your branch."
                    );

                }


                // Delete only the authorised expense.
                if ($is_admin) {

                    $stmt = $conn->prepare(
                        "DELETE FROM expenses
                         WHERE expense_id = ?"
                    );

                    $stmt->bind_param("i", $expense_id);

                } else {

                    $stmt = $conn->prepare(
                        "DELETE FROM expenses
                         WHERE expense_id = ?
                         AND branch_id = ?"
                    );

                    $stmt->bind_param(
                        "ii",
                        $expense_id,
                        $branch_id
                    );

                }

                $stmt->execute();

                if ($stmt->affected_rows !== 1) {

                    $stmt->close();

                    throw new RuntimeException(
                        "Expense deletion failed."
                    );

                }

                $stmt->close();


                // Record the deletion before committing.
                recordExpenseActivity(
                    $conn,
                    "Expense Deleted",
                    "Deleted expense: " . $expense["expense_name"],
                    $is_admin,
                    $expense["branch_id"]
                );


                $conn->commit();

                $transaction_started = false;


                $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

                $_SESSION["expense_message"] =
                    "Expense deleted successfully!";

                $_SESSION["expense_message_type"] = "success";

                header("Location: expenses.php");
                exit();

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
                    "SmartPOS expense deletion error: " .
                    $e->getMessage()
                );

                $message =
                    "Could not delete expense. Please try again.";

                $message_type = "error";

            }

        }

    }


    // ======================================
    // ADD OR UPDATE EXPENSE
    // ======================================

    elseif (isset($_POST["save_expense"])) {

        $expense_name = trim($_POST["expense_name"] ?? "");

        $category = trim($_POST["category"] ?? "");

        $amount_input = trim($_POST["amount"] ?? "");

        $description = trim($_POST["description"] ?? "");

        $expense_date = $_POST["expense_date"] ?? "";

        $expense_id_raw = $_POST["expense_id"] ?? "";


        // Determine branch.
        if ($is_admin) {

            $selected_branch = filter_var(
                $_POST["branch_id"] ?? null,
                FILTER_VALIDATE_INT
            );

            if (
                $selected_branch === false ||
                $selected_branch <= 0 ||
                !isset($active_branches[$selected_branch])
            ) {

                $selected_branch = 0;

            }

        } else {

            // Branch Managers cannot choose another branch.
            $selected_branch = $branch_id;

        }


        // Validate amount.
        $amount_valid = (
            $amount_input !== "" &&
            is_numeric($amount_input) &&
            is_finite((float)$amount_input) &&
            (float)$amount_input > 0
        );

        $amount = $amount_valid
            ? (float)$amount_input
            : 0;


        // Validate date.
        $date_valid = false;

        if (is_string($expense_date)) {

            $date_object = DateTime::createFromFormat(
                "!Y-m-d",
                $expense_date
            );

            $date_valid = (
                $date_object !== false &&
                $date_object->format("Y-m-d") === $expense_date
            );

        }


        // Validate expense ID.
        $expense_id = null;

        if ($expense_id_raw !== "") {

            $expense_id = filter_var(
                $expense_id_raw,
                FILTER_VALIDATE_INT
            );

        }


        $allowed_categories = [
            "Rent",
            "Electricity",
            "Water",
            "Transport",
            "Salaries",
            "Internet",
            "Maintenance",
            "Other"
        ];


        // Validate all submitted information.
        if (
            $expense_name === "" ||
            strlen($expense_name) > 100 ||
            !in_array($category, $allowed_categories, true) ||
            !$amount_valid ||
            strlen($description) > 1000 ||
            !$date_valid ||
            $selected_branch <= 0 ||
            !isset($active_branches[$selected_branch]) ||
            (
                $expense_id_raw !== "" &&
                ($expense_id === false || $expense_id <= 0)
            )
        ) {

            $message =
                "Please enter valid expense details and select an active branch.";

            $message_type = "error";

        } else {

            $transaction_started = false;

            try {

                $conn->begin_transaction();

                $transaction_started = true;


                // ==================================
                // UPDATE EXISTING EXPENSE
                // ==================================

                if ($expense_id_raw !== "") {

                    // Verify expense ownership.
                    if ($is_admin) {

                        $stmt = $conn->prepare(
                            "SELECT expense_id, expense_name, branch_id
                             FROM expenses
                             WHERE expense_id = ?
                             FOR UPDATE"
                        );

                        $stmt->bind_param("i", $expense_id);

                    } else {

                        $stmt = $conn->prepare(
                            "SELECT expense_id, expense_name, branch_id
                             FROM expenses
                             WHERE expense_id = ?
                             AND branch_id = ?
                             FOR UPDATE"
                        );

                        $stmt->bind_param(
                            "ii",
                            $expense_id,
                            $branch_id
                        );

                    }

                    $stmt->execute();

                    $existing_result = $stmt->get_result();

                    $existing_expense = $existing_result->fetch_assoc();

                    $stmt->close();


                    if (!$existing_expense) {

                        throw new DomainException(
                            "Expense does not exist or does not belong to your branch."
                        );

                    }


                    // Administrator may update branch assignment.
                    if ($is_admin) {

                        $stmt = $conn->prepare(
                            "UPDATE expenses

                             SET
                                expense_name = ?,
                                category = ?,
                                amount = ?,
                                description = ?,
                                expense_date = ?,
                                branch_id = ?

                             WHERE expense_id = ?"
                        );

                        $stmt->bind_param(
                            "ssdssii",
                            $expense_name,
                            $category,
                            $amount,
                            $description,
                            $expense_date,
                            $selected_branch,
                            $expense_id
                        );

                    } else {

                        // Manager is restricted to assigned branch.
                        $stmt = $conn->prepare(
                            "UPDATE expenses

                             SET
                                expense_name = ?,
                                category = ?,
                                amount = ?,
                                description = ?,
                                expense_date = ?

                             WHERE expense_id = ?
                             AND branch_id = ?"
                        );

                        $stmt->bind_param(
                            "ssdssii",
                            $expense_name,
                            $category,
                            $amount,
                            $description,
                            $expense_date,
                            $expense_id,
                            $branch_id
                        );

                    }

                    $stmt->execute();

                    $stmt->close();


                    recordExpenseActivity(
                        $conn,
                        "Expense Updated",
                        "Updated expense: " . $expense_name,
                        $is_admin,
                        $selected_branch
                    );


                    $success_message =
                        "Expense updated successfully!";

                }


                // ==================================
                // ADD NEW EXPENSE
                // ==================================

                else {

                    $stmt = $conn->prepare(
                        "INSERT INTO expenses
                        (
                            expense_name,
                            category,
                            amount,
                            description,
                            user_id,
                            expense_date,
                            branch_id
                        )

                        VALUES (?, ?, ?, ?, ?, ?, ?)"
                    );

                    $stmt->bind_param(
                        "ssdsisi",
                        $expense_name,
                        $category,
                        $amount,
                        $description,
                        $user_id,
                        $expense_date,
                        $selected_branch
                    );

                    $stmt->execute();

                    $stmt->close();


                    recordExpenseActivity(
                        $conn,
                        "Expense Added",
                        "Recorded expense: " . $expense_name,
                        $is_admin,
                        $selected_branch
                    );


                    $success_message =
                        "Expense recorded successfully!";

                }


                // Commit expense and audit record together.
                $conn->commit();

                $transaction_started = false;


                // Rotate CSRF token.
                $_SESSION["csrf_token"] =
                    bin2hex(random_bytes(32));


                $_SESSION["expense_message"] =
                    $success_message;

                $_SESSION["expense_message_type"] =
                    "success";


                header("Location: expenses.php");
                exit();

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
                    "SmartPOS expense saving error: " .
                    $e->getMessage()
                );

                $message =
                    "Could not save expense. Please try again.";

                $message_type = "error";

            }

        }

    }

    else {

        http_response_code(400);

        exit("Invalid expense request.");

    }

}


// ==========================================
// DISPLAY SUCCESS OR ERROR MESSAGES
// ==========================================

if (isset($_SESSION["expense_message"])) {

    $message = $_SESSION["expense_message"];

    $message_type =
        $_SESSION["expense_message_type"] ?? "success";

    unset($_SESSION["expense_message"]);
    unset($_SESSION["expense_message_type"]);

}


// ==========================================
// LOAD EXPENSE FOR EDITING
// ==========================================

if (isset($_GET["edit"])) {

    $edit_id = filter_var(
        $_GET["edit"],
        FILTER_VALIDATE_INT
    );

    if ($edit_id !== false && $edit_id > 0) {

        if ($is_admin) {

            $stmt = $conn->prepare(
                "SELECT *
                 FROM expenses
                 WHERE expense_id = ?"
            );

            $stmt->bind_param("i", $edit_id);

        } else {

            $stmt = $conn->prepare(
                "SELECT *
                 FROM expenses
                 WHERE expense_id = ?
                 AND branch_id = ?"
            );

            $stmt->bind_param(
                "ii",
                $edit_id,
                $branch_id
            );

        }

        $stmt->execute();

        $edit_expense = $stmt->get_result()->fetch_assoc();

        $stmt->close();

    }

}


// ==========================================
// GET TOTAL EXPENSES
// ==========================================

if ($is_admin) {

    $total_result = $conn->query(
        "SELECT COALESCE(SUM(amount), 0) AS total_expenses
         FROM expenses"
    );

} else {

    $stmt = $conn->prepare(
        "SELECT COALESCE(SUM(amount), 0) AS total_expenses
         FROM expenses
         WHERE branch_id = ?"
    );

    $stmt->bind_param("i", $branch_id);

    $stmt->execute();

    $total_result = $stmt->get_result();

    $stmt->close();

}

$total_data = $total_result->fetch_assoc();


// ==========================================
// GET RECORDED EXPENSES
// ==========================================

if ($is_admin) {

    $expenses = $conn->query(
        "SELECT
            expenses.*,
            branches.branch_name,

            COALESCE(
                NULLIF(users.full_name, ''),
                users.username
            ) AS recorded_by

         FROM expenses

         LEFT JOIN users
            ON expenses.user_id = users.user_id

         LEFT JOIN branches
            ON expenses.branch_id = branches.branch_id

         ORDER BY expenses.expense_date DESC,
                  expenses.expense_id DESC"
    );

} else {

    $stmt = $conn->prepare(
        "SELECT
            expenses.*,
            branches.branch_name,

            COALESCE(
                NULLIF(users.full_name, ''),
                users.username
            ) AS recorded_by

         FROM expenses

         LEFT JOIN users
            ON expenses.user_id = users.user_id

         LEFT JOIN branches
            ON expenses.branch_id = branches.branch_id

         WHERE expenses.branch_id = ?

         ORDER BY expenses.expense_date DESC,
                  expenses.expense_id DESC"
    );

    $stmt->bind_param("i", $branch_id);

    $stmt->execute();

    $expenses = $stmt->get_result();

    $stmt->close();

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>SmartPOS - Expense Management</title>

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
            width: 90%;
            max-width: 1100px;
            margin: auto;
        }

        h1, h2 {
            color: #17365d;
        }

        .box {
            background: white;
            padding: 20px;
            margin: 20px 0;
            border-radius: 8px;
            box-shadow: 0 0 8px #ccc;
        }

        input, select, textarea {
            width: 100%;
            padding: 10px;
            margin: 8px 0;
        }

        button {
            background: #17365d;
            color: white;
            border: none;
            padding: 12px 20px;
            cursor: pointer;
            border-radius: 4px;
        }

        button:hover {
            background: #24558c;
        }

        .delete-button {
            background: #dc3545;
            padding: 7px 12px;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            background: white;
            margin-top: 15px;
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

        .success {
            background: #d4edda;
            color: #155724;
            padding: 12px;
            margin: 10px 0;
            border-radius: 5px;
        }

        .error {
            background: #f8d7da;
            color: #842029;
            padding: 12px;
            margin: 10px 0;
            border-radius: 5px;
        }

        .edit {
            color: blue;
        }

        .branch-info {
            background: #eef3f8;
            padding: 12px;
            border-radius: 5px;
            margin: 12px 0;
        }

        .table-wrapper {
            overflow-x: auto;
        }

        @media(max-width: 700px) {

            .container {
                width: 100%;
            }

            table {
                font-size: 12px;
            }

            th, td {
                padding: 6px;
            }

        }

    </style>

</head>

<body>

<div class="container">

    <h1>SmartPOS - Expense Management</h1>

    <p>
        Welcome,
        <?php
        echo htmlspecialchars(
            $_SESSION["username"],
            ENT_QUOTES,
            "UTF-8"
        );
        ?>
    </p>

    <a href="dashboard.php">Back to Dashboard</a>


    <?php if ($is_admin) { ?>

        <div class="branch-info">
            Main Owner: You can manage expenses across all active branches.
        </div>

    <?php } else { ?>

        <div class="branch-info">

            Assigned Branch:

            <?php
            echo htmlspecialchars(
                $manager_branch,
                ENT_QUOTES,
                "UTF-8"
            );
            ?>

        </div>

    <?php } ?>


    <?php if ($message !== "") { ?>

        <div class="<?php echo htmlspecialchars($message_type); ?>">

            <?php
            echo htmlspecialchars(
                $message,
                ENT_QUOTES,
                "UTF-8"
            );
            ?>

        </div>

    <?php } ?>


    <!-- EXPENSE FORM -->

    <div class="box">

        <h2>
            <?php
            echo $edit_expense
                ? "Edit Expense"
                : "Record New Expense";
            ?>
        </h2>

        <form method="POST" action="expenses.php">

            <input
                type="hidden"
                name="csrf_token"
                value="<?php
                echo htmlspecialchars(
                    $_SESSION["csrf_token"],
                    ENT_QUOTES,
                    "UTF-8"
                );
                ?>"
            >

            <input
                type="hidden"
                name="expense_id"
                value="<?php
                echo htmlspecialchars(
                    $edit_expense["expense_id"] ?? "",
                    ENT_QUOTES,
                    "UTF-8"
                );
                ?>"
            >


            <?php if ($is_admin) { ?>

                <label>Branch</label>

                <select name="branch_id" required>

                    <option value="">Select Branch</option>

                    <?php foreach ($active_branches as $id => $name) { ?>

                        <option
                            value="<?php echo (int)$id; ?>"
                            <?php
                            echo (
                                (int)($edit_expense["branch_id"] ?? 0) === $id
                            ) ? "selected" : "";
                            ?>
                        >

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

            <?php } else { ?>

                <label>Branch</label>

                <input
                    type="text"
                    value="<?php
                    echo htmlspecialchars(
                        $manager_branch,
                        ENT_QUOTES,
                        "UTF-8"
                    );
                    ?>"
                    readonly
                >

            <?php } ?>


            <label>Expense Name</label>

            <input
                type="text"
                name="expense_name"
                maxlength="100"
                placeholder="e.g. Electricity"
                value="<?php
                echo htmlspecialchars(
                    $edit_expense["expense_name"] ?? "",
                    ENT_QUOTES,
                    "UTF-8"
                );
                ?>"
                required
            >


            <label>Expense Category</label>

            <select name="category" required>

                <option value="">Select Category</option>

                <?php

                $allowed_categories = [
                    "Rent",
                    "Electricity",
                    "Water",
                    "Transport",
                    "Salaries",
                    "Internet",
                    "Maintenance",
                    "Other"
                ];

                foreach ($allowed_categories as $cat) {

                ?>

                    <option
                        value="<?php echo htmlspecialchars($cat); ?>"
                        <?php
                        echo (
                            ($edit_expense["category"] ?? "") === $cat
                        ) ? "selected" : "";
                        ?>
                    >

                        <?php echo htmlspecialchars($cat); ?>

                    </option>

                <?php } ?>

            </select>


            <label>Amount</label>

            <input
                type="number"
                name="amount"
                step="0.01"
                min="0.01"
                value="<?php
                echo htmlspecialchars(
                    $edit_expense["amount"] ?? "",
                    ENT_QUOTES,
                    "UTF-8"
                );
                ?>"
                required
            >


            <label>Description</label>

            <textarea
                name="description"
                rows="3"
                maxlength="1000"
            ><?php
            echo htmlspecialchars(
                $edit_expense["description"] ?? "",
                ENT_QUOTES,
                "UTF-8"
            );
            ?></textarea>


            <label>Expense Date</label>

            <input
                type="date"
                name="expense_date"
                value="<?php
                echo htmlspecialchars(
                    $edit_expense["expense_date"] ?? date("Y-m-d"),
                    ENT_QUOTES,
                    "UTF-8"
                );
                ?>"
                required
            >


            <button type="submit" name="save_expense">

                <?php
                echo $edit_expense
                    ? "Update Expense"
                    : "Save Expense";
                ?>

            </button>


            <?php if ($edit_expense) { ?>

                <a href="expenses.php">Cancel Edit</a>

            <?php } ?>

        </form>

    </div>


    <!-- TOTAL EXPENSES -->

    <div class="box">

        <h2>Total Business Expenses</h2>

        <h1>

            <?php
            echo htmlspecialchars($currency) . " " .
                 number_format(
                     (float)$total_data["total_expenses"],
                     2
                 );
            ?>

        </h1>

    </div>


    <!-- RECORDED EXPENSES -->

    <div class="box">

        <h2>Recorded Expenses</h2>

        <div class="table-wrapper">

            <table>

                <tr>

                    <th>ID</th>

                    <?php if ($is_admin) { ?>
                        <th>Branch</th>
                    <?php } ?>

                    <th>Expense</th>
                    <th>Category</th>
                    <th>Amount</th>
                    <th>Date</th>
                    <th>Recorded By</th>
                    <th>Actions</th>

                </tr>


                <?php if ($expenses && $expenses->num_rows > 0) { ?>

                    <?php while ($expense = $expenses->fetch_assoc()) { ?>

                        <tr>

                            <td>
                                <?php echo (int)$expense["expense_id"]; ?>
                            </td>


                            <?php if ($is_admin) { ?>

                                <td>
                                    <?php
                                    echo htmlspecialchars(
                                        $expense["branch_name"] ?? "Unknown",
                                        ENT_QUOTES,
                                        "UTF-8"
                                    );
                                    ?>
                                </td>

                            <?php } ?>


                            <td>
                                <?php
                                echo htmlspecialchars(
                                    $expense["expense_name"],
                                    ENT_QUOTES,
                                    "UTF-8"
                                );
                                ?>
                            </td>


                            <td>
                                <?php
                                echo htmlspecialchars(
                                    $expense["category"],
                                    ENT_QUOTES,
                                    "UTF-8"
                                );
                                ?>
                            </td>


                            <td>
                                <?php
                                echo htmlspecialchars($currency) . " " .
                                     number_format(
                                         (float)$expense["amount"],
                                         2
                                     );
                                ?>
                            </td>


                            <td>
                                <?php
                                echo htmlspecialchars(
                                    $expense["expense_date"],
                                    ENT_QUOTES,
                                    "UTF-8"
                                );
                                ?>
                            </td>


                            <td>
                                <?php
                                echo htmlspecialchars(
                                    $expense["recorded_by"] ?? "Unknown",
                                    ENT_QUOTES,
                                    "UTF-8"
                                );
                                ?>
                            </td>


                            <td>

                                <a
                                    class="edit"
                                    href="expenses.php?edit=<?php
                                    echo (int)$expense["expense_id"];
                                    ?>"
                                >
                                    Edit
                                </a>

                                <br><br>

                                <form
                                    method="POST"
                                    action="expenses.php"
                                    onsubmit="return confirm('Are you sure you want to delete this expense?');"
                                >

                                    <input
                                        type="hidden"
                                        name="csrf_token"
                                        value="<?php
                                        echo htmlspecialchars(
                                            $_SESSION["csrf_token"],
                                            ENT_QUOTES,
                                            "UTF-8"
                                        );
                                        ?>"
                                    >

                                    <input
                                        type="hidden"
                                        name="expense_id"
                                        value="<?php
                                        echo (int)$expense["expense_id"];
                                        ?>"
                                    >

                                    <button
                                        type="submit"
                                        name="delete_expense"
                                        class="delete-button"
                                    >
                                        Delete
                                    </button>

                                </form>

                            </td>

                        </tr>

                    <?php } ?>

                <?php } else { ?>

                    <tr>

                        <td colspan="<?php echo $is_admin ? 8 : 7; ?>">
                            No expenses recorded yet.
                        </td>

                    </tr>

                <?php } ?>

            </table>

        </div>

    </div>

</div>

</body>
</html>

<?php
$conn->close();
?>