CREATE OR REPLACE VIEW Secure_Customer_PII AS
SELECT 
    cust_id,
    CASE 
        WHEN LENGTH(cust_name) > 2 THEN CONCAT(LEFT(cust_name, 1), '****', RIGHT(cust_name, 1))
        ELSE '***'
    END AS masked_name,
    CONCAT(LEFT(email, 3), '...@', SUBSTRING_INDEX(email, '@', -1)) AS masked_email,
    region,
    (SELECT COUNT(*) FROM Orders o WHERE o.cust_id = c.cust_id) AS total_orders,
    SHA2(CONCAT(cust_id, 'SECRET_SALT_2024'), 256) AS internal_security_hash
FROM Customers c;

DELIMITER //

CREATE FUNCTION EncryptInternalID(p_id INT) 
RETURNS VARCHAR(255)
DETERMINISTIC
BEGIN
    RETURN HEX(AES_ENCRYPT(CAST(p_id AS CHAR), 'Company_Master_Key_99'));
END //

DELIMITER ;
