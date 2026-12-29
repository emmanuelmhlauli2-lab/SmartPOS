<?php

ini_set("display_errors", 1);
ini_set("display_startup_errors", 1);
error_reporting(E_ALL);

session_start();
require_once __DIR__ . "/auth_check.php";
if (!isset($_SESSION["user_id"])) {
    header("Location: index.php");
    exit();
}

// Main Owner and Branch Managers may adjust stock.
$role = $_SESSION["role"] ?? "";
if (!in_array($role, ["admin", "branch_manager"], true)) {
    http_response_code(403);
    die("Access denied. Only the Main Owner or Branch Manager can adjust stock.");
}

require_once "db_connect.php";

$message = "";
$message_type = "";

$user_id = (int)$_SESSION["user_id"];

// Get business settings
$business_result = $conn->query(
    "SELECT business_name, currency
     FROM business_settings
     LIMIT 1"
);

$business = $business_result
    ? $business_result->fetch_assoc()
    : null;

$business_name = $business
    ? $business["business_name"]
    : "SmartPOS";

$currency = $business
    ? $business["currency"]
    : "USD";

// Generate CSRF token
if (empty($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

// Get active branches
$branches = [];

$branch_result = $conn->query(
    "SELECT branch_id, branch_name
     FROM branches
     WHERE status = 'active'
     ORDER BY branch_name"
);

if ($branch_result) {

    while ($branch = $branch_result->fetch_assoc()) {
        $branches[(int)$branch["branch_id"]] = $branch["branch_name"];
    }

}

// Determine selected branch. Branch Managers are always restricted
// to the branch assigned to their account.
if ($role === "branch_manager") {
    $branch_input = $_SESSION["branch_id"] ?? "";
} else {
    $branch_input = $_SERVER["REQUEST_METHOD"] === "POST"
        ? ($_POST["branch_id"] ?? "")
        : ($_GET["branch_id"] ?? "");
}

$selected_branch_id = filter_var(
    $branch_input,
    FILTER_VALIDATE_INT
);

if (
    $selected_branch_id === false ||
    $selected_branch_id <= 0 ||
    !isset($branches[$selected_branch_id])
) {
    $selected_branch_id = 0;
}

// Process stock adjustment
if (
    $_SERVER["REQUEST_METHOD"] === "POST" &&
    isset($_POST["adjust_stock"])
) {

    // Verify CSRF token
    $submitted_token = $_POST["csrf_token"] ?? "";

    if (
        !is_string($submitted_token) ||
        !hash_equals($_SESSION["csrf_token"], $submitted_token)
    ) {

        http_response_code(403);

        $message = "Security verification failed. Please reload the page.";
        $message_type = "error";

    } else {

        $product_id = filter_var(
            $_POST["product_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        $adjustment_type = $_POST["adjustment_type"] ?? "";

        $quantity = filter_var(
            $_POST["quantity"] ?? null,
            FILTER_VALIDATE_INT
        );

        $reason = trim($_POST["reason"] ?? "");

        // Validate submitted information
        if (
            $selected_branch_id <= 0 ||
            !isset($branches[$selected_branch_id]) ||
            $product_id === false ||
            $product_id <= 0 ||
            $quantity === false ||
            $quantity <= 0 ||
            $quantity > 2147483647 ||
            $reason === "" ||
            strlen($reason) > 255 ||
            !in_array(
                $adjustment_type,
                ["stock_in", "stock_out"],
                true
            )
        ) {

            $message = "Please enter valid adjustment details.";
            $message_type = "error";

        } else {

            $transaction_started = false;

            try {

                // Start database transaction
                if (!$conn->begin_transaction()) {
                    throw new RuntimeException(
                        "Could not start transaction."
                    );
                }

                $transaction_started = true;

                // Lock stock for the selected branch and product
                $stmt = $conn->prepare(
                    "SELECT quantity
                     FROM branch_stock
                     WHERE branch_id = ?
                     AND product_id = ?
                     FOR UPDATE"
                );

                if (!$stmt) {
                    throw new RuntimeException(
                        "Could not prepare stock check."
                    );
                }

                $stmt->bind_param(
                    "ii",
                    $selected_branch_id,
                    $product_id
                );

                if (!$stmt->execute()) {

                    $stmt->close();

                    throw new RuntimeException(
                        "Could not check branch stock."
                    );

                }

                $result = $stmt->get_result();

                $product = $result->fetch_assoc();

                $stmt->close();

                if (!$product) {
                    throw new DomainException(
                        "This product is not assigned to the selected branch."
                    );
                }

                $current_stock = (int)$product["quantity"];

                // Calculate new stock
                if ($adjustment_type === "stock_in") {

                    if (
                        $quantity >
                        (2147483647 - $current_stock)
                    ) {

                        throw new DomainException(
                            "Stock quantity is too large."
                        );

                    }

                    $new_stock = $current_stock + $quantity;

                } else {

                    if ($quantity > $current_stock) {

                        throw new DomainException(
                            "Not enough stock available in this branch."
                        );

                    }

                    $new_stock = $current_stock - $quantity;

                }

                // Update branch stock
                $stmt = $conn->prepare(
                    "UPDATE branch_stock
                     SET quantity = ?
                     WHERE branch_id = ?
                     AND product_id = ?"
                );

                if (!$stmt) {
                    throw new RuntimeException(
                        "Could not prepare stock update."
                    );
                }

                $stmt->bind_param(
                    "iii",
                    $new_stock,
                    $selected_branch_id,
                    $product_id
                );

                if (
                    !$stmt->execute() ||
                    $stmt->affected_rows !== 1
                ) {

                    $stmt->close();

                    throw new RuntimeException(
                        "Could not update branch stock."
                    );

                }

                $stmt->close();

                // Record stock adjustment with branch ID
                $stmt = $conn->prepare(
                    "INSERT INTO stock_adjustments
                    (
                        product_id,
                        user_id,
                        branch_id,
                        adjustment_type,
                        quantity,
                        reason
                    )
                    VALUES (?, ?, ?, ?, ?, ?)"
                );

                if (!$stmt) {
                    throw new RuntimeException(
                        "Could not prepare stock history."
                    );
                }

                $stmt->bind_param(
                    "iiisis",
                    $product_id,
                    $user_id,
                    $selected_branch_id,
                    $adjustment_type,
                    $quantity,
                    $reason
                );

                if (!$stmt->execute()) {

                    $stmt->close();

                    throw new RuntimeException(
                        "Could not record stock adjustment."
                    );

                }

                $stmt->close();

                // Complete transaction
                $conn->commit();

                $transaction_started = false;

                // Generate a new CSRF token
                $_SESSION["csrf_token"] =
                    bin2hex(random_bytes(32));

                // Redirect after successful adjustment
                header(
                    "Location: stock_adjustments.php?branch_id=" .
                    $selected_branch_id . "&success=1"
                );

                exit();

            } catch (DomainException $e) {

                if ($transaction_started) {
                    $conn->rollback();
                }

                $message = $e->getMessage();
                $message_type = "error";

            } catch (Throwable $e) {

                if ($transaction_started) {
                    $conn->rollback();
                }

                error_log(
                    "Stock adjustment error: " . $e->getMessage()
                );

                $message = "Stock adjustment failed. Please try again.";
                $message_type = "error";

            }

        }

    }

}

// Success message
if (isset($_GET["success"])) {

    $message = "Stock adjusted successfully!";
    $message_type = "success";

}

// Get products belonging to the selected branch
$products = false;

if ($selected_branch_id > 0) {

    $stmt = $conn->prepare(
        "SELECT
            p.product_id,
            p.product_name,
            bs.quantity
         FROM products p
         INNER JOIN branch_stock bs
            ON p.product_id = bs.product_id
         WHERE bs.branch_id = ?
         ORDER BY p.product_name"
    );

    if ($stmt) {

        $stmt->bind_param(
            "i",
            $selected_branch_id
        );

        $stmt->execute();

        $products = $stmt->get_result();

        $stmt->close();

    }

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>
        Stock Adjustments - <?php
        echo htmlspecialchars($business_name, ENT_QUOTES, "UTF-8");
        ?>
    </title>

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
            margin: 0;
        }

        .header {
            background: #17365d;
            color: white;
            padding: 20px;
        }

        .container {
            max-width: 700px;
            margin: 30px auto;
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.08);
        }

        h2 {
            color: #17365d;
        }

        label {
            display: block;
            margin-top: 18px;
            font-weight: bold;
        }

        input, select, textarea {
            width: 100%;
            padding: 12px;
            margin-top: 7px;
            border: 1px solid #ccc;
            border-radius: 5px;
            box-sizing: border-box;
        }

        button {
            margin-top: 25px;
            width: 100%;
            padding: 13px;
            background: #17365d;
            color: white;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-size: 16px;
        }

        button:hover {
            background: #24558c;
        }

        .success {
            background: #d4edda;
            color: #155724;
            padding: 12px;
            border-radius: 5px;
            margin-bottom: 15px;
        }

        .error {
            background: #f8d7da;
            color: #721c24;
            padding: 12px;
            border-radius: 5px;
            margin-bottom: 15px;
        }

        .branch-info {
            background: #eef3f8;
            padding: 15px;
            border-radius: 6px;
            margin: 15px 0;
        }

        .back {
            display: inline-block;
            margin-top: 20px;
            color: #17365d;
            text-decoration: none;
        }

    </style>

</head>

<body>

<div class="header">

    <h2>
        <?php echo htmlspecialchars($business_name, ENT_QUOTES, "UTF-8"); ?>
    </h2>

    <p><?php echo ($role === "admin") ? "Main Owner" : "Branch Manager"; ?> - Stock Adjustment Management</p>

</div>

<div class="container">

    <h2>Adjust Product Stock</h2>

    <?php if ($message !== "") { ?>

        <div class="<?php echo htmlspecialchars($message_type); ?>">
            <?php echo htmlspecialchars($message, ENT_QUOTES, "UTF-8"); ?>
        </div>

    <?php } ?>

    <!-- Main Owner can choose a branch. Branch Managers are locked to their assigned branch. -->
    <?php if ($role === "admin") { ?>
        <div class="branch-info">
            <form method="GET" action="stock_adjustments.php">
                <label>Select Branch</label>
                <select name="branch_id" required>
                    <option value="">-- Select Branch --</option>
                    <?php foreach ($branches as $id => $name) { ?>
                        <option
                            value="<?php echo (int)$id; ?>"
                            <?php echo ($selected_branch_id === $id) ? "selected" : ""; ?>
                        >
                            <?php echo htmlspecialchars($name, ENT_QUOTES, "UTF-8"); ?>
                        </option>
                    <?php } ?>
                </select>
                <button type="submit">View Branch Stock</button>
            </form>
        </div>
    <?php } ?>

    <?php if ($selected_branch_id > 0) { ?>

        <div class="branch-info">

            <strong>Selected Branch:</strong>

            <?php
            echo htmlspecialchars(
                $branches[$selected_branch_id],
                ENT_QUOTES,
                "UTF-8"
            );
            ?>

        </div>

        <form method="POST">

            <!-- CSRF protection -->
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
                name="branch_id"
                value="<?php echo $selected_branch_id; ?>"
            >

            <label>Select Product</label>

            <select name="product_id" required>

                <option value="">-- Select Product --</option>

                <?php if ($products) { ?>

                    <?php while ($product = $products->fetch_assoc()) { ?>

                        <option value="<?php echo (int)$product["product_id"]; ?>">

                            <?php
                            echo htmlspecialchars(
                                $product["product_name"],
                                ENT_QUOTES,
                                "UTF-8"
                            );
                            ?>

                            - Current Stock: <?php
                            echo (int)$product["quantity"];
                            ?>

                        </option>

                    <?php } ?>

                <?php } ?>

            </select>

            <label>Adjustment Type</label>

            <select name="adjustment_type" required>

                <option value="stock_in">
                    Stock In (Increase Stock)
                </option>

                <option value="stock_out">
                    Stock Out (Decrease Stock)
                </option>

            </select>

            <label>Quantity</label>

            <input
                type="number"
                name="quantity"
                min="1"
                step="1"
                required
            >

            <label>Reason for Adjustment</label>

            <textarea
                name="reason"
                rows="4"
                maxlength="255"
                required
                placeholder="Example: New stock received"
            ></textarea>

            <button type="submit" name="adjust_stock">
                Adjust Stock
            </button>

        </form>

    <?php } else { ?>

        <p>Please select a branch to view and adjust its stock.</p>

    <?php } ?>

    <a class="back" href="dashboard.php">
        &larr; Back to Dashboard
    </a>

</div>

</body>
</html>

<?php
$conn->close();
?>