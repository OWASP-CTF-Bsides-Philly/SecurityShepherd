package servlets.module.challenge;

import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class SessionManagement2ChangePasswordTest {
  @Test
  void generatedPasswordHasFullLengthAndNoExcludedCharacters() {
    String first = SessionManagement2ChangePassword.generatePassword();
    String second = SessionManagement2ChangePassword.generatePassword();

    assertTrue(first.matches("[A-Za-z0-9]{32}"));
    assertTrue(second.matches("[A-Za-z0-9]{32}"));
    assertNotEquals(first, second);
  }
}
