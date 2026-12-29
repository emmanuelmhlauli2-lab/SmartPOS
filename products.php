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
$message_type = "";

$is_admin = ($_SESSION["role"] ?? "") === "admin";

$user_branch_id = (int)($_SESSION["branch_id"] ?? 0);

// Cashiers must have an assigned active branch
if (!$is_admin) {

    $stmt = $conn->prepare(
        "SELECT branch_name
         FROM branches
         WHERE branch_id = ?
         AND status = 'active'"
    );

    if (!$stmt) {
        die("Could not verify branch.");
    }

    $stmt->bind_param("i", $user_branch_id);
    $stmt->execute();

    $branch_check = $stmt->get_result();

    if ($branch_check->num_rows !== 1) {
        session_destroy();
        header("Location: index.php");
        exit();
    }

    $user_branch_name = $branch_check->fetch_assoc()["branch_name"];

    $stmt->close();
}

// Generate CSRF token
if (empty($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

$csrf_token = $_SESSION["csrf_token"];

// Business settings
$business_result = $conn->query(
    "SELECT business_name, currency
     FROM business_settings
     LIMIT 1"
);

$business = $business_result
    ? $business_result->fetch_assoc()
    : null;

$business_name = $business["business_name"] ?? "SmartPOS";
$currency = $business["currency"] ?? "USD";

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

        $branches[(int)$branch["branch_id"]] =
            $branch["branch_name"];

    }

}

// Helper function to validate category
function categoryExists($conn, $category_id)
{
    $stmt = $conn->prepare(
        "SELECT category_id
         FROM categories
         WHERE category_id = ?"
    );

    if (!$stmt) {
        return false;
    }

    $stmt->bind_param("i", $category_id);
    $stmt->execute();

    $result = $stmt->get_result();

    $exists = $result->num_rows === 1;

    $stmt->close();

    return $exists;
}

// Handle product operations
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $submitted_token = $_POST["csrf_token"] ?? "";

    if (
        !is_string($submitted_token) ||
        !hash_equals($csrf_token, $submitted_token)
    ) {

        http_response_code(403);

        $message = "Invalid security token. Please refresh the page.";
        $message_type = "error";

    } elseif (!$is_admin) {

        $message = "Only the Main Owner can manage the shared product catalogue.";
        $message_type = "error";

    }

    // ADD PRODUCT
    elseif (isset($_POST["add_product"])) {

        $product_name = trim($_POST["product_name"] ?? "");

        $category_id = filter_var(
            $_POST["category_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        $price_input = $_POST["price"] ?? "";

        $cost_input = $_POST["cost_price"] ?? "";

        $initial_quantity = filter_var(
            $_POST["initial_quantity"] ?? null,
            FILTER_VALIDATE_INT
        );

        $initial_branch_id = filter_var(
            $_POST["initial_branch_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        $price_valid = (
            is_numeric($price_input) &&
            is_finite((float)$price_input) &&
            (float)$price_input >= 0
        );

        $cost_valid = (
            is_numeric($cost_input) &&
            is_finite((float)$cost_input) &&
            (float)$cost_input >= 0
        );

        $price = $price_valid ? (float)$price_input : 0;

        $cost_price = $cost_valid ? (float)$cost_input : 0;

        if (
            $product_name === "" ||
            strlen($product_name) > 100 ||
            $category_id === false ||
            $category_id <= 0 ||
            !categoryExists($conn, $category_id) ||
            !$price_valid ||
            !$cost_valid ||
            $initial_quantity === false ||
            $initial_quantity < 0 ||
            $initial_quantity > 2147483647 ||
            $initial_branch_id === false ||
            $initial_branch_id <= 0 ||
            !isset($branches[$initial_branch_id])
        ) {

            $message = "Please enter valid product details and select an active branch.";
            $message_type = "error";

        } else {

            $transaction_started = false;

            try {

                $conn->begin_transaction();

                $transaction_started = true;

                // Create product in the shared catalogue.
                // The old quantity column is kept at zero.
                $stmt = $conn->prepare(
                    "INSERT INTO products
                    (
                        product_name,
                        category_id,
                        price,
                        cost_price,
                        quantity
                    )
                    VALUES (?, ?, ?, ?, 0)"
                );

                if (!$stmt) {
                    throw new Exception("Could not prepare product creation.");
                }

                $stmt->bind_param(
                    "sidd",
                    $product_name,
                    $category_id,
                    $price,
                    $cost_price
                );

                if (!$stmt->execute()) {

                    $stmt->close();

                    throw new Exception("Could not create product.");

                }

                $product_id = $conn->insert_id;

                $stmt->close();

                // Create zero-stock records for every active branch
                $stmt = $conn->prepare(
                    "INSERT INTO branch_stock
                    (branch_id, product_id, quantity)
                    SELECT branch_id, ?, 0
                    FROM branches
                    WHERE status = 'active'"
                );

                if (!$stmt) {
                    throw new Exception("Could not create branch stock records.");
                }

                $stmt->bind_param("i", $product_id);

                if (!$stmt->execute()) {

                    $stmt->close();

                    throw new Exception("Could not initialise branch stock.");

                }

                $stmt->close();

                // Set opening stock for selected branch
                if ($initial_quantity > 0) {

                    $stmt = $conn->prepare(
                        "UPDATE branch_stock
                         SET quantity = ?
                         WHERE branch_id = ?
                         AND product_id = ?"
                    );

                    if (!$stmt) {
                        throw new Exception("Could not set opening stock.");
                    }

                    $stmt->bind_param(
                        "iii",
                        $initial_quantity,
                        $initial_branch_id,
                        $product_id
                    );

                    if (!$stmt->execute() || $stmt->affected_rows !== 1) {

                        $stmt->close();

                        throw new Exception("Could not set branch opening stock.");

                    }

                    $stmt->close();

                }

                $conn->commit();

                $transaction_started = false;

                $message = "Product added successfully! Opening stock assigned to " .
                    $branches[$initial_branch_id] . ".";

                $message_type = "success";

                $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

                $csrf_token = $_SESSION["csrf_token"];

            } catch (Throwable $e) {

                if ($transaction_started) {
                    $conn->rollback();
                }

                error_log("Product creation error: " . $e->getMessage());

                $message = "Could not add product. Please try again.";
                $message_type = "error";

            }

        }

    }

    // UPDATE PRODUCT
    elseif (isset($_POST["update_product"])) {

        $product_id = filter_var(
            $_POST["product_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        $product_name = trim($_POST["product_name"] ?? "");

        $category_id = filter_var(
            $_POST["category_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        $price_input = $_POST["price"] ?? "";

        $cost_input = $_POST["cost_price"] ?? "";

        $price_valid = (
            is_numeric($price_input) &&
            is_finite((float)$price_input) &&
            (float)$price_input >= 0
        );

        $cost_valid = (
            is_numeric($cost_input) &&
            is_finite((float)$cost_input) &&
            (float)$cost_input >= 0
        );

        $price = $price_valid ? (float)$price_input : 0;

        $cost_price = $cost_valid ? (float)$cost_input : 0;

        if (
            $product_id === false ||
            $product_id <= 0 ||
            $product_name === "" ||
            strlen($product_name) > 100 ||
            $category_id === false ||
            $category_id <= 0 ||
            !categoryExists($conn, $category_id) ||
            !$price_valid ||
            !$cost_valid
        ) {

            $message = "Please enter valid product details.";
            $message_type = "error";

        } else {

            $stmt = $conn->prepare(
                "UPDATE products
                 SET product_name = ?,
                     category_id = ?,
                     price = ?,
                     cost_price = ?
                 WHERE product_id = ?"
            );

            if ($stmt) {

                $stmt->bind_param(
                    "siddi",
                    $product_name,
                    $category_id,
                    $price,
                    $cost_price,
                    $product_id
                );

                if ($stmt->execute()) {

                    $message = "Product updated successfully! Branch stock was not changed.";
                    $message_type = "success";

                    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

                    $csrf_token = $_SESSION["csrf_token"];

                } else {

                    $message = "Error updating product.";
                    $message_type = "error";

                }

                $stmt->close();

            } else {

                $message = "Could not prepare product update.";
                $message_type = "error";

            }

        }

    }

    // DELETE PRODUCT
    elseif (isset($_POST["delete_product"])) {

        $product_id = filter_var(
            $_POST["product_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        if ($product_id === false || $product_id <= 0) {

            $message = "Invalid product selected.";
            $message_type = "error";

        } else {

            $transaction_started = false;

            try {

                $conn->begin_transaction();

                $transaction_started = true;

                // Check whether product has historical records
                $stmt = $conn->prepare(
                    "SELECT
                        (SELECT COUNT(*)
                         FROM sale_items
                         WHERE product_id = ?)

                        +

                        (SELECT COUNT(*)
                         FROM return_items
                         WHERE product_id = ?)

                        +

                        (SELECT COUNT(*)
                         FROM stock_adjustments
                         WHERE product_id = ?) AS usage_count"
                );

                if (!$stmt) {
                    throw new Exception("Could not check product history.");
                }

                $stmt->bind_param(
                    "iii",
                    $product_id,
                    $product_id,
                    $product_id
                );

                $stmt->execute();

                $usage = $stmt->get_result()->fetch_assoc();

                $stmt->close();

                if ((int)$usage["usage_count"] > 0) {

                    throw new DomainException(
                        "This product has historical records and cannot be deleted."
                    );

                }

                // Delete branch stock records first
                $stmt = $conn->prepare(
                    "DELETE FROM branch_stock
                     WHERE product_id = ?"
                );

                if (!$stmt) {
                    throw new Exception("Could not remove branch stock records.");
                }

                $stmt->bind_param("i", $product_id);

                if (!$stmt->execute()) {

                    $stmt->close();

                    throw new Exception("Could not remove branch stock.");

                }

                $stmt->close();

                // Delete product from catalogue
                $stmt = $conn->prepare(
                    "DELETE FROM products
                     WHERE product_id = ?"
                );

                if (!$stmt) {
                    throw new Exception("Could not prepare product deletion.");
                }

                $stmt->bind_param("i", $product_id);

                if (!$stmt->execute() || $stmt->affected_rows !== 1) {

                    $stmt->close();

                    throw new Exception("Could not delete product.");

                }

                $stmt->close();

                $conn->commit();

                $transaction_started = false;

                $message = "Product deleted successfully!";
                $message_type = "success";

                $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

                $csrf_token = $_SESSION["csrf_token"];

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

                error_log("Product deletion error: " . $e->getMessage());

                $message = "Could not delete product. It may be linked to other records.";
                $message_type = "error";

            }

        }

    }

}

// Get product for editing
$edit_product = null;

if ($is_admin && isset($_GET["edit"])) {

    $edit_id = filter_var(
        $_GET["edit"],
        FILTER_VALIDATE_INT
    );

    if ($edit_id !== false && $edit_id > 0) {

        $stmt = $conn->prepare(
            "SELECT *
             FROM products
             WHERE product_id = ?"
        );

        $stmt->bind_param("i", $edit_id);
        $stmt->execute();

        $edit_product = $stmt->get_result()->fetch_assoc();

        $stmt->close();

    }

}

// Get categories
$categories = $conn->query(
    "SELECT *
     FROM categories
     ORDER BY category_name"
);

// Search products
$search = trim($_GET["search"] ?? "");

$stmt = $conn->prepare(
    "SELECT
        p.product_id,
        p.product_name,
        p.category_id,
        p.price,
        p.cost_price,
        c.category_name

     FROM products p

     LEFT JOIN categories c
        ON p.category_id = c.category_id

     WHERE p.product_name LIKE ?

     ORDER BY p.product_id DESC"
);

$search_term = "%" . $search . "%";

$stmt->bind_param("s", $search_term);

$stmt->execute();

$result = $stmt->get_result();

$stmt->close();

// Get branch stock separately
$stock_by_product = [];

if ($is_admin) {

    $stock_result = $conn->query(
        "SELECT product_id, branch_id, quantity
         FROM branch_stock"
    );

} else {

    $stock_stmt = $conn->prepare(
        "SELECT product_id, branch_id, quantity
         FROM branch_stock
         WHERE branch_id = ?"
    );

    $stock_stmt->bind_param("i", $user_branch_id);

    $stock_stmt->execute();

    $stock_result = $stock_stmt->get_result();

    $stock_stmt->close();

}

if ($stock_result) {

    while ($stock = $stock_result->fetch_assoc()) {

        $stock_by_product[(int)$stock["product_id"]]
                         [(int)$stock["branch_id"]] =
            (int)$stock["quantity"];

    }

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>
Products - <?php echo htmlspecialchars($business_name); ?>
</title>

<style>

* {
    box-sizing: border-box;
}

body {
    font-family: Arial, sans-serif;
    background: #f4f6fa;
    margin: 0;
    color: #263238;
}

header {
    background: #17365d;
    color: white;
    padding: 22px;
    text-align: center;
}

.container {
    width: 90%;
    max-width: 1200px;
    margin: 30px auto;
}

.top-link {
    display: inline-block;
    margin-bottom: 20px;
    color: #17365d;
    text-decoration: none;
    font-weight: bold;
}

.panel {
    background: white;
    padding: 25px;
    border-radius: 10px;
    margin-bottom: 25px;
    box-shadow: 0 3px 12px rgba(0,0,0,0.06);
}

h2 {
    color: #17365d;
    margin-top: 0;
}

.form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 15px;
}

input, select {
    width: 100%;
    padding: 12px;
    border: 1px solid #ccc;
    border-radius: 5px;
}

button {
    background: #17365d;
    color: white;
    padding: 12px 20px;
    border: none;
    border-radius: 5px;
    cursor: pointer;
}

button:hover {
    background: #24558c;
}

.cancel {
    display: inline-block;
    padding: 12px 20px;
    background: #777;
    color: white;
    text-decoration: none;
    border-radius: 5px;
}

.message {
    padding: 12px;
    border-radius: 5px;
    margin-bottom: 20px;
}

.success {
    background: #d1e7dd;
    color: #0f5132;
}

.error {
    background: #f8d7da;
    color: #842029;
}

.search-form {
    display: flex;
    gap: 10px;
    margin-bottom: 20px;
}

.search-form input {
    max-width: 350px;
}

.table-wrapper {
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 750px;
}

th, td {
    padding: 13px;
    border-bottom: 1px solid #eee;
    text-align: left;
}

th {
    background: #17365d;
    color: white;
}

tr:hover {
    background: #f8f9fc;
}

.low {
    color: #d18a16;
    font-weight: bold;
}

.out {
    color: #dc3545;
    font-weight: bold;
}

.in-stock {
    color: green;
    font-weight: bold;
}

.edit-link {
    color: #0d6efd;
    text-decoration: none;
    margin-right: 10px;
    font-weight: bold;
}

.delete-button {
    background: none;
    color: #dc3545;
    padding: 0;
    font-weight: bold;
}

.delete-button:hover {
    background: none;
    text-decoration: underline;
}

.note {
    background: #eef3f8;
    padding: 13px;
    border-radius: 5px;
    margin-bottom: 15px;
}

@media(max-width: 600px) {

    .container {
        width: 95%;
    }

    .search-form {
        flex-direction: column;
    }

}

</style>

</head>

<body>

<header>

    <h1><?php echo htmlspecialchars($business_name); ?></h1>

    <p>Product Management</p>

</header>

<div class="container">

<a class="top-link" href="dashboard.php">
    &larr; Back to Dashboard
</a>

<?php if ($message !== "") { ?>

<div class="message <?php echo htmlspecialchars($message_type); ?>">

    <?php echo htmlspecialchars($message); ?>

</div>

<?php } ?>

<?php if ($is_admin) { ?>

<div class="panel">

<h2>
    <?php echo $edit_product ? "Edit Product" : "Add New Product"; ?>
</h2>

<?php if ($edit_product) { ?>

<div class="note">
    Editing product information does not change stock quantities at any branch.
    Use Stock Adjustments to change branch stock.
</div>

<?php } else { ?>

<div class="note">
    New products are added to the shared catalogue.
    Each active branch receives its own stock record.
    You can assign opening stock to one branch.
</div>

<?php } ?>

<form method="POST">

<input type="hidden"
       name="csrf_token"
       value="<?php echo htmlspecialchars($csrf_token); ?>">

<?php if ($edit_product) { ?>

<input type="hidden"
       name="product_id"
       value="<?php echo (int)$edit_product["product_id"]; ?>">

<?php } ?>

<div class="form-grid">

<input type="text"
       name="product_name"
       placeholder="Product Name"
       maxlength="100"
       value="<?php echo htmlspecialchars($edit_product["product_name"] ?? ""); ?>"
       required>

<select name="category_id" required>

<option value="">Select Category</option>

<?php if ($categories) { ?>

    <?php while ($category = $categories->fetch_assoc()) { ?>

        <option
            value="<?php echo (int)$category["category_id"]; ?>"
            <?php
            echo (
                $edit_product &&
                $edit_product["category_id"] == $category["category_id"]
            ) ? "selected" : "";
            ?>
        >

            <?php echo htmlspecialchars($category["category_name"]); ?>

        </option>

    <?php } ?>

<?php } ?>

</select>

<input type="number"
       name="price"
       placeholder="Selling Price"
       min="0"
       step="0.01"
       value="<?php echo htmlspecialchars($edit_product["price"] ?? ""); ?>"
       required>

<input type="number"
       name="cost_price"
       placeholder="Cost Price"
       min="0"
       step="0.01"
       value="<?php echo htmlspecialchars($edit_product["cost_price"] ?? ""); ?>"
       required>

<?php if (!$edit_product) { ?>

<select name="initial_branch_id" required>

    <option value="">Select Opening Stock Branch</option>

    <?php foreach ($branches as $id => $name) { ?>

        <option value="<?php echo (int)$id; ?>">

            <?php echo htmlspecialchars($name); ?>

        </option>

    <?php } ?>

</select>

<input type="number"
       name="initial_quantity"
       placeholder="Opening Stock Quantity"
       min="0"
       step="1"
       value="0"
       required>

<?php } ?>

</div>

<br>

<?php if ($edit_product) { ?>

<button type="submit" name="update_product">
    Update Product
</button>

<a class="cancel" href="products.php">
    Cancel
</a>

<?php } else { ?>

<button type="submit" name="add_product">
    Add Product
</button>

<?php } ?>

</form>

</div>

<?php } else { ?>

<div class="panel">

<h2>Product Catalogue</h2>

<div class="note">
    You can view products and stock available at your assigned branch.
    Contact the Main Owner for product catalogue changes.
</div>

<p>
    <strong>Assigned Branch:</strong>
    <?php echo htmlspecialchars($user_branch_name); ?>
</p>

</div>

<?php } ?>

<div class="panel">

<h2>Available Products</h2>

<form method="GET" class="search-form">

<input type="text"
       name="search"
       placeholder="Search product name..."
       value="<?php echo htmlspecialchars($search); ?>">

<button type="submit">Search</button>

<a class="cancel" href="products.php">Clear</a>

</form>

<div class="table-wrapper">

<table>

<tr>

    <th>ID</th>

    <th>Product Name</th>

    <th>Category</th>

    <th>Selling Price</th>

    <?php if ($is_admin) { ?>

        <th>Cost Price</th>

    <?php } ?>

    <?php foreach ($branches as $id => $name) { ?>

        <?php if ($is_admin || $id === $user_branch_id) { ?>

            <th>
                <?php echo htmlspecialchars($name); ?> Stock
            </th>

        <?php } ?>

    <?php } ?>

    <?php if ($is_admin) { ?>

        <th>Actions</th>

    <?php } ?>

</tr>

<?php if ($result && $result->num_rows > 0) { ?>

    <?php while ($row = $result->fetch_assoc()) { ?>

        <tr>

            <td>
                <?php echo (int)$row["product_id"]; ?>
            </td>

            <td>
                <?php echo htmlspecialchars($row["product_name"]); ?>
            </td>

            <td>
                <?php
                echo htmlspecialchars(
                    $row["category_name"] ?? "Uncategorised"
                );
                ?>
            </td>

            <td>

                <?php
                echo htmlspecialchars($currency) . " " .
                     number_format($row["price"], 2);
                ?>

            </td>

            <?php if ($is_admin) { ?>

                <td>

                    <?php
                    echo htmlspecialchars($currency) . " " .
                         number_format($row["cost_price"], 2);
                    ?>

                </td>

            <?php } ?>

            <?php foreach ($branches as $id => $name) { ?>

                <?php if ($is_admin || $id === $user_branch_id) { ?>

                    <?php

                    $quantity = $stock_by_product[(int)$row["product_id"]][$id] ?? 0;

                    ?>

                    <td>

                        <strong><?php echo (int)$quantity; ?></strong>

                        <br>

                        <?php if ($quantity === 0) { ?>

                            <span class="out">Out of Stock</span>

                        <?php } elseif ($quantity <= 5) { ?>

                            <span class="low">Low Stock</span>

                        <?php } else { ?>

                            <span class="in-stock">In Stock</span>

                        <?php } ?>

                    </td>

                <?php } ?>

            <?php } ?>

            <?php if ($is_admin) { ?>

                <td>

                    <a class="edit-link"
                       href="products.php?edit=<?php echo (int)$row["product_id"]; ?>">

                        Edit

                    </a>

                    <form method="POST"
                          style="display:inline;"
                          onsubmit="return confirm('Are you sure you want to delete this product?');">

                        <input type="hidden"
                               name="csrf_token"
                               value="<?php echo htmlspecialchars($csrf_token); ?>">

                        <input type="hidden"
                               name="product_id"
                               value="<?php echo (int)$row["product_id"]; ?>">

                        <button type="submit"
                                name="delete_product"
                                class="delete-button">

                            Delete

                        </button>

                    </form>

                </td>

            <?php } ?>

        </tr>

    <?php } ?>

<?php } else { ?>

    <tr>

        <td colspan="<?php
            echo 3 +
                 ($is_admin ? 1 : 0) +
                 ($is_admin ? count($branches) : 1) +
                 ($is_admin ? 1 : 0);
        ?>">

            No products found.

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