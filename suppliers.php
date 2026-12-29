```php
<?php

require_once __DIR__ . "/auth_check.php";

// Administrators only
if ($_SESSION["role"] !== "admin") {
    http_response_code(403);
    exit("Access denied. Administrators only.");
}

// Prevent caching of this management page
header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");

// CSRF protection
if (empty($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

$csrf_token = $_SESSION["csrf_token"];

$message = "";
$message_type = "success";

// Safe output function
function e($value) {
    return htmlspecialchars((string)($value ?? ""), ENT_QUOTES, "UTF-8");
}

// Verify CSRF token
function verifySupplierCsrf() {

    if (
        !isset($_POST["csrf_token"]) ||
        !hash_equals(
            $_SESSION["csrf_token"],
            $_POST["csrf_token"]
        )
    ) {
        http_response_code(403);
        exit("Invalid security token. Please refresh the page and try again.");
    }
}

// Process POST requests
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    verifySupplierCsrf();

    // ADD SUPPLIER
    if (isset($_POST["add_supplier"])) {

        $supplier_name = trim($_POST["supplier_name"] ?? "");
        $contact_person = trim($_POST["contact_person"] ?? "");
        $phone_number = trim($_POST["phone_number"] ?? "");
        $email = trim($_POST["email"] ?? "");
        $address = trim($_POST["address"] ?? "");

        if ($supplier_name === "") {

            $message = "Supplier name is required!";
            $message_type = "error";

        } elseif (
            $email !== "" &&
            !filter_var($email, FILTER_VALIDATE_EMAIL)
        ) {

            $message = "Please enter a valid email address!";
            $message_type = "error";

        } else {

            try {

                $stmt = $conn->prepare("
                    INSERT INTO suppliers
                    (
                        supplier_name,
                        contact_person,
                        phone_number,
                        email,
                        address
                    )
                    VALUES (?, ?, ?, ?, ?)
                ");

                $stmt->bind_param(
                    "sssss",
                    $supplier_name,
                    $contact_person,
                    $phone_number,
                    $email,
                    $address
                );

                $stmt->execute();
                $stmt->close();

                header("Location: suppliers.php?added=1");
                exit();

            } catch (mysqli_sql_exception $e) {

                error_log("Supplier insertion error: " . $e->getMessage());

                $message = "Unable to add supplier. Please try again.";
                $message_type = "error";
            }
        }
    }

    // UPDATE SUPPLIER
    elseif (isset($_POST["update_supplier"])) {

        $supplier_id = filter_var(
            $_POST["supplier_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        $supplier_name = trim($_POST["supplier_name"] ?? "");
        $contact_person = trim($_POST["contact_person"] ?? "");
        $phone_number = trim($_POST["phone_number"] ?? "");
        $email = trim($_POST["email"] ?? "");
        $address = trim($_POST["address"] ?? "");

        if (!$supplier_id || $supplier_id <= 0) {

            $message = "Invalid supplier!";
            $message_type = "error";

        } elseif ($supplier_name === "") {

            $message = "Supplier name is required!";
            $message_type = "error";

        } elseif (
            $email !== "" &&
            !filter_var($email, FILTER_VALIDATE_EMAIL)
        ) {

            $message = "Please enter a valid email address!";
            $message_type = "error";

        } else {

            try {

                $stmt = $conn->prepare("
                    UPDATE suppliers SET
                        supplier_name = ?,
                        contact_person = ?,
                        phone_number = ?,
                        email = ?,
                        address = ?
                    WHERE supplier_id = ?
                ");

                $stmt->bind_param(
                    "sssssi",
                    $supplier_name,
                    $contact_person,
                    $phone_number,
                    $email,
                    $address,
                    $supplier_id
                );

                $stmt->execute();

                $updated = $stmt->affected_rows;
                $stmt->close();

                if ($updated >= 0) {

                    header("Location: suppliers.php?updated=1");
                    exit();

                }

            } catch (mysqli_sql_exception $e) {

                error_log("Supplier update error: " . $e->getMessage());

                $message = "Unable to update supplier. Please try again.";
                $message_type = "error";
            }
        }
    }

    // DELETE SUPPLIER
    elseif (isset($_POST["delete_supplier"])) {

        $supplier_id = filter_var(
            $_POST["supplier_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        if (!$supplier_id || $supplier_id <= 0) {

            $message = "Invalid supplier!";
            $message_type = "error";

        } else {

            try {

                $stmt = $conn->prepare("
                    DELETE FROM suppliers
                    WHERE supplier_id = ?
                ");

                $stmt->bind_param("i", $supplier_id);

                $stmt->execute();

                $deleted = $stmt->affected_rows;

                $stmt->close();

                if ($deleted > 0) {

                    header("Location: suppliers.php?deleted=1");
                    exit();

                } else {

                    $message = "Supplier not found.";
                    $message_type = "error";
                }

            } catch (mysqli_sql_exception $e) {

                error_log("Supplier deletion error: " . $e->getMessage());

                $message = "Unable to delete supplier. The supplier may be linked to existing records.";
                $message_type = "error";
            }
        }
    }
}

// SUCCESS MESSAGES
if (isset($_GET["added"])) {
    $message = "Supplier added successfully!";
}

if (isset($_GET["updated"])) {
    $message = "Supplier updated successfully!";
}

if (isset($_GET["deleted"])) {
    $message = "Supplier deleted successfully!";
}

// GET SUPPLIER FOR EDITING
$edit_supplier = null;

if (isset($_GET["edit"])) {

    $supplier_id = filter_var(
        $_GET["edit"],
        FILTER_VALIDATE_INT
    );

    if ($supplier_id && $supplier_id > 0) {

        $stmt = $conn->prepare("
            SELECT *
            FROM suppliers
            WHERE supplier_id = ?
        ");

        $stmt->bind_param("i", $supplier_id);

        $stmt->execute();

        $result = $stmt->get_result();

        $edit_supplier = $result->fetch_assoc();

        $stmt->close();

        if (!$edit_supplier) {
            $message = "Supplier not found.";
            $message_type = "error";
        }

    } else {

        $message = "Invalid supplier ID.";
        $message_type = "error";
    }
}

// GET ALL SUPPLIERS
$suppliers = $conn->query("
    SELECT *
    FROM suppliers
    ORDER BY supplier_id DESC
");

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Supplier Management - SmartPOS</title>

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
            margin: 0;
            padding: 20px;
        }

        .container {
            max-width: 1100px;
            margin: auto;
        }

        .header {
            background: #17365d;
            color: white;
            padding: 20px;
            border-radius: 8px;
        }

        .box {
            background: white;
            padding: 20px;
            margin-top: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 6px rgba(0,0,0,0.08);
        }

        input {
            width: 100%;
            padding: 11px;
            margin: 8px 0 15px;
            border: 1px solid #ccc;
            border-radius: 5px;
            box-sizing: border-box;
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
            background: #24558a;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }

        th, td {
            padding: 12px;
            border-bottom: 1px solid #ddd;
            text-align: left;
        }

        th {
            background: #17365d;
            color: white;
        }

        tr:nth-child(even) {
            background: #f8f9fa;
        }

        .edit {
            color: #0879c9;
            text-decoration: none;
        }

        .delete {
            background: #dc3545;
            color: white;
            padding: 7px 10px;
            border: none;
            border-radius: 4px;
            cursor: pointer;
        }

        .delete:hover {
            background: #b52a37;
        }

        .message {
            padding: 12px;
            margin-top: 15px;
            border-radius: 5px;
        }

        .success {
            background: #dff0d8;
            color: #245724;
        }

        .error {
            background: #f8d7da;
            color: #842029;
        }

        .back {
            color: white;
            text-decoration: none;
        }

        .delete-form {
            display: inline;
        }

        .table-wrapper {
            overflow-x: auto;
        }

    </style>

</head>

<body>

<div class="container">

    <div class="header">

        <h2>SmartPOS - Supplier Management</h2>

        <a class="back" href="dashboard.php">
            ← Back to Dashboard
        </a>

    </div>

    <?php if ($message !== ""): ?>

        <div class="message <?php echo e($message_type); ?>">
            <?php echo e($message); ?>
        </div>

    <?php endif; ?>

    <div class="box">

        <h3>
            <?php
            echo $edit_supplier
                ? "Edit Supplier"
                : "Add New Supplier";
            ?>
        </h3>

        <form method="POST" action="suppliers.php">

            <input
                type="hidden"
                name="csrf_token"
                value="<?php echo e($csrf_token); ?>"
            >

            <?php if ($edit_supplier): ?>

                <input
                    type="hidden"
                    name="supplier_id"
                    value="<?php echo (int)$edit_supplier["supplier_id"]; ?>"
                >

            <?php endif; ?>

            <label>Supplier Name *</label>

            <input
                type="text"
                name="supplier_name"
                required
                value="<?php echo e($edit_supplier["supplier_name"] ?? ""); ?>"
            >

            <label>Contact Person</label>

            <input
                type="text"
                name="contact_person"
                value="<?php echo e($edit_supplier["contact_person"] ?? ""); ?>"
            >

            <label>Phone Number</label>

            <input
                type="text"
                name="phone_number"
                value="<?php echo e($edit_supplier["phone_number"] ?? ""); ?>"
            >

            <label>Email Address</label>

            <input
                type="email"
                name="email"
                value="<?php echo e($edit_supplier["email"] ?? ""); ?>"
            >

            <label>Address</label>

            <input
                type="text"
                name="address"
                value="<?php echo e($edit_supplier["address"] ?? ""); ?>"
            >

            <?php if ($edit_supplier): ?>

                <button type="submit" name="update_supplier">
                    Update Supplier
                </button>

                <a href="suppliers.php">Cancel</a>

            <?php else: ?>

                <button type="submit" name="add_supplier">
                    Add Supplier
                </button>

            <?php endif; ?>

        </form>

    </div>

    <div class="box">

        <h3>Registered Suppliers</h3>

        <div class="table-wrapper">

            <table>

                <thead>

                    <tr>
                        <th>ID</th>
                        <th>Supplier Name</th>
                        <th>Contact Person</th>
                        <th>Phone</th>
                        <th>Email</th>
                        <th>Address</th>
                        <th>Actions</th>
                    </tr>

                </thead>

                <tbody>

                    <?php if ($suppliers->num_rows > 0): ?>

                        <?php while ($row = $suppliers->fetch_assoc()): ?>

                            <tr>

                                <td>
                                    <?php echo (int)$row["supplier_id"]; ?>
                                </td>

                                <td>
                                    <?php echo e($row["supplier_name"]); ?>
                                </td>

                                <td>
                                    <?php echo e($row["contact_person"]); ?>
                                </td>

                                <td>
                                    <?php echo e($row["phone_number"]); ?>
                                </td>

                                <td>
                                    <?php echo e($row["email"]); ?>
                                </td>

                                <td>
                                    <?php echo e($row["address"]); ?>
                                </td>

                                <td>

                                    <a
                                        class="edit"
                                        href="suppliers.php?edit=<?php echo (int)$row["supplier_id"]; ?>"
                                    >
                                        Edit
                                    </a>

                                    |

                                    <form
                                        method="POST"
                                        action="suppliers.php"
                                        class="delete-form"
                                        onsubmit="return confirm('Are you sure you want to delete this supplier?');"
                                    >

                                        <input
                                            type="hidden"
                                            name="csrf_token"
                                            value="<?php echo e($csrf_token); ?>"
                                        >

                                        <input
                                            type="hidden"
                                            name="supplier_id"
                                            value="<?php echo (int)$row["supplier_id"]; ?>"
                                        >

                                        <button
                                            type="submit"
                                            name="delete_supplier"
                                            class="delete"
                                        >
                                            Delete
                                        </button>

                                    </form>

                                </td>

                            </tr>

                        <?php endwhile; ?>

                    <?php else: ?>

                        <tr>
                            <td colspan="7" style="text-align:center;">
                                No suppliers registered yet.
                            </td>
                        </tr>

                    <?php endif; ?>

                </tbody>

            </table>

        </div>

    </div>

</div>

</body>
</html>

<?php

$conn->close();

?>
```