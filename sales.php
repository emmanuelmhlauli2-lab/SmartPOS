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

require_once "db_connect.php";

$message = "";

$is_admin = (
    isset($_SESSION["role"]) &&
    $_SESSION["role"] === "admin"
);

// Initialise cart
if (!isset($_SESSION["cart"]) || !is_array($_SESSION["cart"])) {
    $_SESSION["cart"] = [];
}

// Generate CSRF token
if (empty($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

// Get active branches
$branches = [];
$active_branches = [];

$branch_result = $conn->query(
    "SELECT branch_id, branch_name
     FROM branches
     WHERE status = 'active'
     ORDER BY branch_name"
);

if ($branch_result) {
    while ($row = $branch_result->fetch_assoc()) {
        $id = (int)$row["branch_id"];

        $branches[] = $row;
        $active_branches[$id] = $row["branch_name"];
    }
}

// Determine sales branch
$branch_id = null;
$branch_name = "";

if ($is_admin) {

    // Main Owner chooses the branch
    $saved_branch = (int)($_SESSION["pos_branch_id"] ?? 0);

    if ($saved_branch > 0 &&
        isset($active_branches[$saved_branch])) {

        $branch_id = $saved_branch;
        $branch_name = $active_branches[$saved_branch];

    } else {

        unset($_SESSION["pos_branch_id"]);

    }

} else {

    // Cashiers use only their assigned branch
    $branch_id = (int)($_SESSION["branch_id"] ?? 0);

    if (
        $branch_id <= 0 ||
        !isset($active_branches[$branch_id])
    ) {
        session_destroy();
        header("Location: index.php");
        exit();
    }

    $branch_name = $active_branches[$branch_id];
}

// Process submitted forms
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token
    $submitted_token = $_POST["csrf_token"] ?? "";

    if (
        !is_string($submitted_token) ||
        !hash_equals($_SESSION["csrf_token"], $submitted_token)
    ) {

        http_response_code(403);
        $message = "Security verification failed. Please reload the page.";

    } elseif (isset($_POST["select_branch"]) && $is_admin) {

        // Main Owner selects a branch
        $selected_branch = filter_var(
            $_POST["branch_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        if (
            $selected_branch === false ||
            $selected_branch <= 0 ||
            !isset($active_branches[$selected_branch])
        ) {

            $message = "Please select a valid active branch.";

        } elseif (
            !empty($_SESSION["cart"]) &&
            $selected_branch !== $branch_id
        ) {

            $message = "Please complete or clear your cart before changing branches.";

        } else {

            $_SESSION["pos_branch_id"] = $selected_branch;

            $branch_id = $selected_branch;
            $branch_name = $active_branches[$selected_branch];

            $message = "Sales branch selected successfully.";

        }

    } elseif (empty($branch_id)) {

        $message = "Please select a sales branch before continuing.";

    } else {

        // ADD PRODUCT TO CART
        if (isset($_POST["add_to_cart"])) {

            $product_id = filter_var(
                $_POST["product_id"] ?? null,
                FILTER_VALIDATE_INT
            );

            $quantity = filter_var(
                $_POST["quantity"] ?? null,
                FILTER_VALIDATE_INT
            );

            if (
                $product_id !== false &&
                $product_id > 0 &&
                $quantity !== false &&
                $quantity > 0
            ) {

                $stmt = $conn->prepare(
                    "SELECT p.product_name, bs.quantity
                     FROM products p
                     INNER JOIN branch_stock bs
                        ON p.product_id = bs.product_id
                     WHERE p.product_id = ?
                     AND bs.branch_id = ?"
                );

                if (!$stmt) {

                    $message = "Could not prepare product request.";

                } else {

                    $stmt->bind_param(
                        "ii",
                        $product_id,
                        $branch_id
                    );

                    $stmt->execute();

                    $result = $stmt->get_result();

                    if ($result->num_rows === 1) {

                        $product = $result->fetch_assoc();

                        $current_quantity = (int)(
                            $_SESSION["cart"][$product_id] ?? 0
                        );

                        if (
                            ($current_quantity + $quantity) <=
                            (int)$product["quantity"]
                        ) {

                            $_SESSION["cart"][$product_id] =
                                $current_quantity + $quantity;

                            $message = "Product added to cart successfully!";

                        } else {

                            $message = "Invalid quantity or insufficient branch stock.";

                        }

                    } else {

                        $message = "Product is not available at this branch.";

                    }

                    $stmt->close();

                }

            } else {

                $message = "Please select a valid product and quantity.";

            }
        }

        // REMOVE PRODUCT FROM CART
        elseif (isset($_POST["remove_from_cart"])) {

            $product_id = filter_var(
                $_POST["product_id"] ?? null,
                FILTER_VALIDATE_INT
            );

            if (
                $product_id !== false &&
                $product_id > 0 &&
                isset($_SESSION["cart"][$product_id])
            ) {

                unset($_SESSION["cart"][$product_id]);

                $message = "Product removed from cart.";

            } else {

                $message = "Invalid product selected.";

            }
        }

        // PROCESS PAYMENT
        elseif (isset($_POST["process_payment"])) {

            $payment_method = $_POST["payment_method"] ?? "";

            if (empty($_SESSION["cart"])) {

                $message = "Your shopping cart is empty.";

            } elseif (!in_array(
                $payment_method,
                ["cash", "mobile_money", "card"],
                true
            )) {

                $message = "Please select a valid payment method.";

            } else {

                $transaction_started = false;

                try {

                    $conn->begin_transaction();
                    $transaction_started = true;

                    $total = 0;
                    $sale_items = [];

                    // Lock and check branch stock
                    foreach ($_SESSION["cart"] as $cart_product_id => $quantity) {

                        $product_id = filter_var(
                            (string)$cart_product_id,
                            FILTER_VALIDATE_INT
                        );

                        $quantity = filter_var(
                            $quantity,
                            FILTER_VALIDATE_INT
                        );

                        if (
                            $product_id === false ||
                            $product_id <= 0 ||
                            $quantity === false ||
                            $quantity <= 0
                        ) {

                            throw new Exception("Invalid shopping cart details.");

                        }

                        $stmt = $conn->prepare(
                            "SELECT
                                p.product_name,
                                p.price,
                                p.cost_price,
                                bs.quantity
                             FROM branch_stock bs
                             INNER JOIN products p
                                ON bs.product_id = p.product_id
                             WHERE bs.branch_id = ?
                             AND bs.product_id = ?
                             FOR UPDATE"
                        );

                        if (!$stmt) {
                            throw new Exception("Could not check branch stock.");
                        }

                        $stmt->bind_param(
                            "ii",
                            $branch_id,
                            $product_id
                        );

                        if (!$stmt->execute()) {
                            $stmt->close();
                            throw new Exception("Could not retrieve product information.");
                        }

                        $result = $stmt->get_result();

                        if ($result->num_rows !== 1) {
                            $stmt->close();
                            throw new Exception("A product is not available in this branch.");
                        }

                        $product = $result->fetch_assoc();
                        $stmt->close();

                        if ($quantity > (int)$product["quantity"]) {

                            throw new Exception(
                                "Insufficient stock for " .
                                $product["product_name"]
                            );

                        }

                        $unit_price = (float)$product["price"];
                        $unit_cost = (float)$product["cost_price"];

                        $subtotal = round(
                            $unit_price * $quantity,
                            2
                        );

                        $total += $subtotal;

                        $sale_items[] = [
                            "product_id" => $product_id,
                            "quantity" => $quantity,
                            "price" => $unit_price,
                            "cost_price" => $unit_cost,
                            "subtotal" => $subtotal
                        ];

                    }

                    $total = round($total, 2);

                    // Save sale with its branch ID
                    $user_id = (int)$_SESSION["user_id"];

                    $stmt = $conn->prepare(
                        "INSERT INTO sales
                        (user_id, branch_id, total_amount)
                        VALUES (?, ?, ?)"
                    );

                    if (!$stmt) {
                        throw new Exception("Could not prepare sale record.");
                    }

                    $stmt->bind_param(
                        "iid",
                        $user_id,
                        $branch_id,
                        $total
                    );

                    if (!$stmt->execute()) {
                        $stmt->close();
                        throw new Exception("Could not save sale.");
                    }

                    $sale_id = $conn->insert_id;
                    $stmt->close();

                    // Save sale items and reduce branch stock
                    foreach ($sale_items as $item) {

                        // Save sale item
                        $stmt = $conn->prepare(
                            "INSERT INTO sale_items
                            (sale_id, product_id, quantity,
                             unit_price, unit_cost, subtotal)
                            VALUES (?, ?, ?, ?, ?, ?)"
                        );

                        if (!$stmt) {
                            throw new Exception("Could not prepare sale items.");
                        }

                        $stmt->bind_param(
                            "iiiddd",
                            $sale_id,
                            $item["product_id"],
                            $item["quantity"],
                            $item["price"],
                            $item["cost_price"],
                            $item["subtotal"]
                        );

                        if (!$stmt->execute()) {
                            $stmt->close();
                            throw new Exception("Could not save sale item.");
                        }

                        $stmt->close();

                        // Reduce stock in the selected branch only
                        $stmt = $conn->prepare(
                            "UPDATE branch_stock
                             SET quantity = quantity - ?
                             WHERE branch_id = ?
                             AND product_id = ?
                             AND quantity >= ?"
                        );

                        if (!$stmt) {
                            throw new Exception("Could not prepare stock update.");
                        }

                        $stmt->bind_param(
                            "iiii",
                            $item["quantity"],
                            $branch_id,
                            $item["product_id"],
                            $item["quantity"]
                        );

                        if (
                            !$stmt->execute() ||
                            $stmt->affected_rows !== 1
                        ) {

                            $stmt->close();

                            throw new Exception(
                                "Stock could not be updated for product ID " .
                                $item["product_id"]
                            );

                        }

                        $stmt->close();

                    }

                    // Record payment
                    $stmt = $conn->prepare(
                        "INSERT INTO payments
                        (sale_id, amount_paid, payment_method)
                        VALUES (?, ?, ?)"
                    );

                    if (!$stmt) {
                        throw new Exception("Could not prepare payment record.");
                    }

                    $stmt->bind_param(
                        "ids",
                        $sale_id,
                        $total,
                        $payment_method
                    );

                    if (!$stmt->execute()) {
                        $stmt->close();
                        throw new Exception("Could not record payment.");
                    }

                    $stmt->close();

                    // Complete transaction
                    $conn->commit();
                    $transaction_started = false;

                    // Clear cart
                    $_SESSION["cart"] = [];

                    // Generate new CSRF token
                    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

                    // Open receipt
                    header("Location: receipt.php?sale_id=" . $sale_id);
                    exit();

                } catch (Throwable $e) {

                    if ($transaction_started) {
                        $conn->rollback();
                    }

                    error_log(
                        "SmartPOS sale error: " . $e->getMessage()
                    );

                    $message = "Sale could not be completed. Please check stock and try again.";

                }

            }

        }

    }

}

// Get available products for selected branch
$products = false;

if (!empty($branch_id)) {

    $stmt = $conn->prepare(
        "SELECT
            p.product_id,
            p.product_name,
            p.price,
            bs.quantity
         FROM products p
         INNER JOIN branch_stock bs
            ON p.product_id = bs.product_id
         WHERE bs.branch_id = ?
         ORDER BY p.product_name"
    );

    if ($stmt) {

        $stmt->bind_param("i", $branch_id);
        $stmt->execute();

        $products = $stmt->get_result();

    }

}

// Get cart products
$cart_items = [];
$total = 0;

if (!empty($branch_id)) {

    foreach ($_SESSION["cart"] as $product_id => $quantity) {

        $product_id = (int)$product_id;
        $quantity = (int)$quantity;

        if ($product_id <= 0 || $quantity <= 0) {
            unset($_SESSION["cart"][$product_id]);
            continue;
        }

        $stmt = $conn->prepare(
            "SELECT
                p.product_name,
                p.price,
                bs.quantity AS available_stock
             FROM products p
             INNER JOIN branch_stock bs
                ON p.product_id = bs.product_id
             WHERE p.product_id = ?
             AND bs.branch_id = ?"
        );

        if (!$stmt) {
            continue;
        }

        $stmt->bind_param(
            "ii",
            $product_id,
            $branch_id
        );

        $stmt->execute();

        $result = $stmt->get_result();

        if ($product = $result->fetch_assoc()) {

            $subtotal = (float)$product["price"] * $quantity;
            $total += $subtotal;

            $cart_items[] = [
                "product_id" => $product_id,
                "product_name" => $product["product_name"],
                "price" => $product["price"],
                "quantity" => $quantity,
                "subtotal" => $subtotal
            ];

        } else {

            unset($_SESSION["cart"][$product_id]);

        }

        $stmt->close();

    }

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Point of Sale - SmartPOS</title>

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
            margin: 0;
            padding: 20px;
        }

        .container {
            max-width: 1000px;
            margin: 20px auto;
            background: white;
            padding: 25px;
            border-radius: 8px;
        }

        h1, h2 {
            color: #17365d;
        }

        input, select {
            padding: 10px;
            margin: 8px 0;
        }

        button {
            background: #17365d;
            color: white;
            padding: 10px 18px;
            border: none;
            border-radius: 4px;
            cursor: pointer;
        }

        button:hover {
            background: #24558c;
        }

        button:disabled {
            background: #999;
            cursor: not-allowed;
        }

        .remove-button {
            background: #dc3545;
        }

        .message {
            padding: 12px;
            background: #e8f5e9;
            margin: 15px 0;
            border-radius: 5px;
        }

        .branch-box {
            background: #f2f4f7;
            padding: 15px;
            border-radius: 6px;
            margin: 20px 0;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }

        th, td {
            padding: 12px;
            border: 1px solid #ddd;
            text-align: center;
        }

        th {
            background: #17365d;
            color: white;
        }

    </style>

</head>

<body>

<div class="container">

    <h1>SmartPOS - Point of Sale</h1>

    <p>
        Welcome,
        <?php echo htmlspecialchars($_SESSION["username"], ENT_QUOTES, "UTF-8"); ?>
    </p>

    <a href="dashboard.php">Back to Dashboard</a>

    <hr>

    <?php if ($is_admin) { ?>

        <div class="branch-box">

            <h2>Select Sales Branch</h2>

            <form method="POST">

                <input type="hidden"
                       name="csrf_token"
                       value="<?php echo htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8"); ?>">

                <select name="branch_id" required>

                    <option value="">Choose Branch</option>

                    <?php foreach ($branches as $branch) { ?>

                        <option
                            value="<?php echo (int)$branch["branch_id"]; ?>"
                            <?php echo ($branch_id == $branch["branch_id"]) ? "selected" : ""; ?>>

                            <?php echo htmlspecialchars($branch["branch_name"], ENT_QUOTES, "UTF-8"); ?>

                        </option>

                    <?php } ?>

                </select>

                <button type="submit" name="select_branch">
                    Select Branch
                </button>

            </form>

        </div>

    <?php } else { ?>

        <div class="branch-box">
            <strong>Assigned Branch:</strong>
            <?php echo htmlspecialchars($branch_name, ENT_QUOTES, "UTF-8"); ?>
        </div>

    <?php } ?>

    <?php if ($message !== "") { ?>

        <div class="message">
            <?php echo htmlspecialchars($message, ENT_QUOTES, "UTF-8"); ?>
        </div>

    <?php } ?>

    <?php if (empty($branch_id)) { ?>

        <p>Please select an active branch before processing sales.</p>

    <?php } else { ?>

        <h2>
            Sales at:
            <?php echo htmlspecialchars($branch_name, ENT_QUOTES, "UTF-8"); ?>
        </h2>

        <h2>Select Products</h2>

        <form method="POST">

            <input type="hidden"
                   name="csrf_token"
                   value="<?php echo htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8"); ?>">

            <label>Select Product:</label>

            <select name="product_id" required>

                <option value="">Choose Product</option>

                <?php if ($products) { ?>

                    <?php while ($product = $products->fetch_assoc()) { ?>

                        <option value="<?php echo (int)$product["product_id"]; ?>">

                            <?php echo htmlspecialchars($product["product_name"], ENT_QUOTES, "UTF-8"); ?>

                            - Price: <?php echo number_format($product["price"], 2); ?>

                            - Stock: <?php echo (int)$product["quantity"]; ?>

                        </option>

                    <?php } ?>

                <?php } ?>

            </select>

            <br>

            <label>Quantity:</label>

            <input type="number"
                   name="quantity"
                   min="1"
                   step="1"
                   required>

            <br>

            <button type="submit" name="add_to_cart">
                Add to Cart
            </button>

        </form>

    <?php } ?>

    <hr>

    <h2>Shopping Cart</h2>

    <table>

        <tr>
            <th>Product</th>
            <th>Price</th>
            <th>Quantity</th>
            <th>Subtotal</th>
            <th>Action</th>
        </tr>

        <?php foreach ($cart_items as $item) { ?>

        <tr>

            <td>
                <?php echo htmlspecialchars($item["product_name"], ENT_QUOTES, "UTF-8"); ?>
            </td>

            <td>
                <?php echo number_format($item["price"], 2); ?>
            </td>

            <td>
                <?php echo (int)$item["quantity"]; ?>
            </td>

            <td>
                <?php echo number_format($item["subtotal"], 2); ?>
            </td>

            <td>

                <form method="POST"
                      onsubmit="return confirm('Remove this product from the cart?');">

                    <input type="hidden"
                           name="csrf_token"
                           value="<?php echo htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8"); ?>">

                    <input type="hidden"
                           name="product_id"
                           value="<?php echo (int)$item["product_id"]; ?>">

                    <button type="submit"
                            name="remove_from_cart"
                            class="remove-button">

                        Remove

                    </button>

                </form>

            </td>

        </tr>

        <?php } ?>

    </table>

    <h3>Total Amount: <?php echo number_format($total, 2); ?></h3>

    <?php if (!empty($cart_items)) { ?>

        <hr>

        <h2>Process Payment</h2>

        <form method="POST">

            <input type="hidden"
                   name="csrf_token"
                   value="<?php echo htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8"); ?>">

            <label>Payment Method:</label>

            <select name="payment_method" required>

                <option value="">Select Payment Method</option>
                <option value="cash">Cash</option>
                <option value="mobile_money">Mobile Money</option>
                <option value="card">Card</option>

            </select>

            <br><br>

            <button type="submit" name="process_payment">
                Complete Sale
            </button>

        </form>

    <?php } ?>

</div>

</body>
</html>

<?php
$conn->close();
?>