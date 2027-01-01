package controllers

import (
	"errors"

	"github.com/gofiber/fiber/v3"

	"LCM/internal/api/middlewares"
	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// CustomActionController bedient die benutzerdefinierten Aktionen
// (wiederverwendbare Command-Listen für Gruppen-Rules).
type CustomActionController struct {
	actions *services.CustomActionService
}

func NewCustomActionController(actions *services.CustomActionService) *CustomActionController {
	return &CustomActionController{actions: actions}
}

func mapCustomActionError(err error) error {
	if errors.Is(err, repositories.ErrNotFound) {
		return errCustomNotFound
	}
	return mapSentinel(err, customActionErrors)
}

// List - GET /api/v1/custom-actions (rules:manage)
func (ctrl *CustomActionController) List(c fiber.Ctx) error {
	actions, err := ctrl.actions.List()
	if err != nil {
		return err
	}
	// Befehle können Zugangsdaten enthalten, und kein Muster erkennt jede
	// Schreibweise. Wer Aktionen nur auswählt, bekommt Name und Beschreibung.
	if !canReadActionCommands(c) {
		for i := range actions {
			actions[i].Commands = ""
		}
	}
	return c.JSON(actions)
}

// canReadActionCommands: Die Befehle eigener Aktionen liest, wer sie auch
// bearbeiten darf.
func canReadActionCommands(c fiber.Ctx) bool {
	return middlewares.CurrentUser(c).HasPermission(domain.PermSettingsManage)
}

type customActionRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Commands    string `json:"commands"`
}

// Create - POST /api/v1/custom-actions (rules:manage)
func (ctrl *CustomActionController) Create(c fiber.Ctx) error {
	var req customActionRequest
	if err := bindBody(c, &req); err != nil {
		return err
	}
	if err := checkLine("name", req.Name, maxNameLen); err != nil {
		return err
	}
	if err := checkText("description", req.Description, maxDescriptionLen); err != nil {
		return err
	}
	if err := checkText("commands", req.Commands, maxScriptLen); err != nil {
		return err
	}
	action, err := ctrl.actions.Create(req.Name, req.Description, req.Commands, actor(c))
	if err != nil {
		return mapCustomActionError(err)
	}
	return c.Status(fiber.StatusCreated).JSON(action)
}

// Update - PATCH /api/v1/custom-actions/:id (rules:manage)
func (ctrl *CustomActionController) Update(c fiber.Ctx) error {
	id, err := paramID(c)
	if err != nil {
		return err
	}
	var req customActionRequest
	if err := bindBody(c, &req); err != nil {
		return err
	}
	if err := checkLine("name", req.Name, maxNameLen); err != nil {
		return err
	}
	if err := checkText("description", req.Description, maxDescriptionLen); err != nil {
		return err
	}
	if err := checkText("commands", req.Commands, maxScriptLen); err != nil {
		return err
	}
	action, err := ctrl.actions.Update(id, req.Name, req.Description, req.Commands, actor(c))
	if err != nil {
		return mapCustomActionError(err)
	}
	return c.JSON(action)
}

// Delete - DELETE /api/v1/custom-actions/:id (rules:manage)
func (ctrl *CustomActionController) Delete(c fiber.Ctx) error {
	id, err := paramID(c)
	if err != nil {
		return err
	}
	if err := ctrl.actions.Delete(id, actor(c)); err != nil {
		return mapCustomActionError(err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
